#include <android/log.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include "shadowhook.h"
#include "zygisk.hpp"

#define LOG_TAG "NeteaseProfileZygisk"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// 阶段1灰度开关：默认关闭，本阶段不安装任何 hook。
static constexpr bool kEnableCpuinfoHook = false;

// libmsaoaidsec.so anti-tamper self-kill executes:
//   mov eax, 0xdead1007 ; mov byte ptr [rax], 0x61
// We do NOT try to hide the tamper detection. We simply make the self-kill
// store land on a writable page so the process never faults.
static const uintptr_t TRAP_ADDR = 0xdead1007UL;
static const uintptr_t TRAP_PAGE = TRAP_ADDR & ~static_cast<uintptr_t>(0xfff);
static volatile uint8_t *g_trap_page = nullptr;
static struct sigaction g_old_segv;
static bool g_has_old_segv = false;

static void segv_handler(int sig, siginfo_t *info, void *uctx) {
    if (info && reinterpret_cast<uintptr_t>(info->si_addr) == TRAP_ADDR) {
        ucontext_t *uc = static_cast<ucontext_t *>(uctx);
        // Redirect the base register used by the faulting store to our page.
        // If mmap succeeded this handler is never invoked for that address;
        // this is the fallback when MAP_FIXED failed.
        if (g_trap_page) {
            uc->uc_mcontext.gregs[REG_RAX] =
                static_cast<greg_t>(reinterpret_cast<uintptr_t>(g_trap_page) + (TRAP_ADDR - TRAP_PAGE));
        }
        LOGI("intercepted anti-tamper self-kill at 0xdead1007");
        return;
    }
    if (g_has_old_segv) {
        if (g_old_segv.sa_flags & SA_SIGINFO) g_old_segv.sa_sigaction(sig, info, uctx);
        else g_old_segv.sa_handler(sig);
        return;
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void install_bypass() {
    g_trap_page = static_cast<volatile uint8_t *>(
        mmap(reinterpret_cast<void *>(TRAP_PAGE), 4096, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    if (g_trap_page == MAP_FAILED) {
        LOGE("mmap trap page failed errno=%d; relying on SIGSEGV handler", errno);
        g_trap_page = nullptr;
    } else {
        LOGI("trap page mapped at %llx", static_cast<unsigned long long>(TRAP_PAGE));
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, &g_old_segv) == 0) {
        g_has_old_segv = true;
        LOGI("SIGSEGV handler installed");
    } else {
        LOGE("sigaction failed errno=%d", errno);
    }
}

static void ensure_characteristics_property() {
    const char *flag = "/data/local/tmp/lsp_anti_emulator.disabled";
    const char *value = access(flag, F_OK) == 0 ? "tablet" : "phone";
    struct Candidate { const char *path; bool magisk_subcmd; };
    Candidate candidates[] = {
        {"/system/bin/resetprop", false}, {"/sbin/resetprop", false},
        {"/debug_ramdisk/resetprop", false}, {"/data/adb/magisk/resetprop", false},
        {"/data/adb/magisk/magisk", true}, {"/data/adb/ksu/bin/resetprop", false},
        {"/data/adb/ksu/bin/ksu", true}, {nullptr, false}
    };
    for (auto &c : candidates) {
        if (!c.path || access(c.path, X_OK) != 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            if (c.magisk_subcmd) execl(c.path, c.path, "resetprop", "ro.build.characteristics", value, (char*)nullptr);
            else execl(c.path, "resetprop", "ro.build.characteristics", value, (char*)nullptr);
            _exit(127);
        } else if (pid < 0) { LOGE("fork resetprop failed errno=%d", errno); return; }
        int st = 0; bool finished=false, timed_out=false, need_next=false;
        for (int waited=0; waited<300; waited+=10) {
            pid_t r = waitpid(pid, &st, WNOHANG);
            if (r == pid) { finished=true; break; }
            if (r < 0) { LOGE("waitpid resetprop failed errno=%d", errno); return; }
            usleep(10000);
        }
        if (!finished) { timed_out=true; kill(pid, SIGKILL); waitpid(pid, &st, 0); }
        if (timed_out) { LOGE("resetprop %s timeout; killed", c.path); continue; }
        int rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        if (rc == 127) { LOGE("resetprop %s exec failed rc=127; try next", c.path); need_next=true; continue; }
        LOGI("resetprop %s ro.build.characteristics %s rc=%d", c.path, value, rc);
        return; // 成功或明确失败都结束，不再试其他候选
    }
    LOGE("no resetprop executable found; native characteristics fallback skipped");
}



// CPU info is handled by houdini per-app; do NOT bind-mount /proc/cpuinfo here.
// Overriding it conflicts with the houdini bridge and crashes the app (Runtime aborting in libhoudini.so).
class ProfileModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
        LOGI("onLoad");
        int sh_rc = shadowhook_init(SHADOWHOOK_MODE_SHARED, false);
        if (sh_rc == 0) LOGI("shadowhook_init OK rc=%d", sh_rc);
        else LOGE("shadowhook_init failed rc=%d init_errno=%d", sh_rc, shadowhook_get_init_errno());
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!args || !args->nice_name || !env) return;
        const char *name = env->GetStringUTFChars(args->nice_name, nullptr);
        if (!name) return;
        bool target = strstr(name, "com.netease.cloudmusic") != nullptr;
        env->ReleaseStringUTFChars(args->nice_name, name);
        is_target = target;
        if (target) {
            LOGI("target app detected");
            api->setOption(zygisk::FORCE_DENYLIST_UNMOUNT);
            LOGI("forced denylist unmount");
            install_bypass();
            ensure_characteristics_property();
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override { /* no-op: houdini owns cpuinfo */ }
    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {}
    void postServerSpecialize(const zygisk::ServerSpecializeArgs *) override {}

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(ProfileModule)
