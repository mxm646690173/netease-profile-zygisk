#include <android/log.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <ucontext.h>
#include <unistd.h>
#include "zygisk.hpp"

#define LOG_TAG "NeteaseProfileZygisk"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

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



// Hide x86 CPU identity: bind-mount LDPlayer ARM cpuinfo template over /proc/cpuinfo.
// In postAppSpecialize the app has its own mount namespace, so this is per-app only.
static void hide_x86_cpuinfo() {
    const char *tmpl = "/data/local/tmp/cpuinfo_arm64_clean";
    const char *target = "/proc/cpuinfo";
    if (mount(tmpl, target, nullptr, MS_BIND, nullptr) == 0) {
        LOGI("mounted ARM cpuinfo over /proc/cpuinfo");
    } else {
        LOGE("cpuinfo bind mount failed errno=%d", errno);
    }
}
class ProfileModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
        LOGI("onLoad");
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
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (is_target) hide_x86_cpuinfo();
    }
    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {}
    void postServerSpecialize(const zygisk::ServerSpecializeArgs *) override {}

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(ProfileModule)
