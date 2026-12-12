#include <android/log.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include <cstdio>
#include <sys/system_properties.h>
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

static volatile bool g_mumu_mount_enabled = false;
static bool g_mumu_target = false;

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

// ---- P1: 展示属性 resetprop（opt-in，默认关闭；只改 model/brand/manufacturer，绝不碰 ABI/bridge）----
static const char kDisplayPropFlag[] = "/data/local/tmp/enable_display_prop_fix";
static const char kDisplayPropBackup[] = "/data/local/tmp/display_prop_backup.txt";

static void display_resetprop_one(const char *key, const char *value) {
    const char *rp = "/data/adb/ksu/bin/resetprop";
    if (access(rp, X_OK) != 0) { LOGE("display prop: resetprop not executable"); return; }
    pid_t pid = fork();
    if (pid == 0) {
        execl(rp, "resetprop", key, value, (char*)nullptr);
        _exit(127);
    } else if (pid < 0) {
        LOGE("display prop: fork failed errno=%d", errno); return;
    }
    int st = 0; bool finished = false;
    for (int waited = 0; waited < 300; waited += 10) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) { finished = true; break; }
        if (r < 0) { LOGE("display prop: waitpid failed errno=%d", errno); return; }
        usleep(10000);
    }
    if (!finished) {
        kill(pid, SIGKILL); waitpid(pid, &st, 0);
        LOGE("display prop: %s timeout; killed", key); return;
    }
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    LOGI("display prop resetprop %s=%s rc=%d", key, value, rc);
}

static void apply_display_props() {
    // 无完整备份绝不改属性：O_EXCL 只备份一次；open/读值/write 任一失败即 unlink 备份并放弃
    int fd = open(kDisplayPropBackup, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        LOGE("display prop: backup open failed errno=%d; skip resetprop", errno);
        return;
    }
    const char *keys[] = { "ro.product.model", "ro.product.brand", "ro.product.manufacturer", nullptr };
    bool backed_up = true;
    for (int i = 0; keys[i]; ++i) {
        char orig[256] = {0};
        __system_property_get(keys[i], orig);
        if (orig[0] == '\0') {
            LOGE("display prop: orig value empty for %s; abort backup", keys[i]);
            backed_up = false;
            break;
        }
        char line[320];
        int n = snprintf(line, sizeof(line), "%s=%s\n", keys[i], orig);
        if (n <= 0 || n >= (int)sizeof(line)) {
            LOGE("display prop: snprintf failed for %s", keys[i]);
            backed_up = false;
            break;
        }
        ssize_t wrote = write(fd, line, (size_t)n);
        if (wrote != (ssize_t)n) {
            LOGE("display prop: backup write failed for %s errno=%d", keys[i], errno);
            backed_up = false;
            break;
        }
    }
    close(fd);
    if (!backed_up) {
        unlink(kDisplayPropBackup);
        LOGE("display prop: incomplete backup removed; skip resetprop");
        return;
    }
    LOGI("display prop: original values backed up once");
    display_resetprop_one("ro.product.model", "24129PN74G");
    display_resetprop_one("ro.product.brand", "Xiaomi");
    display_resetprop_one("ro.product.manufacturer", "xiaomi");
}

// ---- MuMu ARM cpuinfo view（opt-in，默认关闭，不进启动链）----
static const char kMumuCpuinfoOut[] = "/data/local/tmp/cpuinfo_arm64_mumu";
static const char kMumuEnableFlag[] = "/data/local/tmp/enable_mumu_cpuinfo_mount";

static bool prepare_cpuinfo_template() {
    static char src[8192];
    const char *paths[] = { "/system/lib64/arm64/cpuinfo",
                            "/system/lib64/houdini/arm64/cpuinfo", nullptr };
    ssize_t n = 0;
    for (int i = 0; paths[i]; ++i) {
        int fd = open(paths[i], O_RDONLY);
        if (fd < 0) continue;
        n = read(fd, src, sizeof(src) - 1);
        close(fd);
        if (n > 0) break;
    }
    if (n <= 0) {
        LOGE("mumu cpuinfo: read template failed errno=%d", errno);
        return false;
    }
    src[n] = '\0';
    static char out[8192];
    size_t oi = 0;
    char *line = src;
    while (line && *line && oi + 64 < sizeof(out)) {
        char *nl = strchr(line, '\n');
        size_t len = nl ? static_cast<size_t>(nl - line) : strlen(line);
        if (len >= 8 && strncmp(line, "Hardware", 8) == 0) {
            const char *repl = "Hardware : Kirin9020";
            size_t rl = strlen(repl);
            memcpy(out + oi, repl, rl); oi += rl;
        } else {
            memcpy(out + oi, line, len); oi += len;
        }
        if (nl) { out[oi++] = '\n'; line = nl + 1; }
        else line = nullptr;
    }
    out[oi] = '\0';
    int wfd = open(kMumuCpuinfoOut, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (wfd < 0) {
        LOGE("mumu cpuinfo: open out failed errno=%d", errno);
        return false;
    }
    ssize_t wrote = write(wfd, out, oi);
    close(wfd);
    if (wrote != static_cast<ssize_t>(oi)) {
        LOGE("mumu cpuinfo: write out failed errno=%d", errno);
        return false;
    }
    LOGI("mumu cpuinfo: template ready bytes=%zu", oi);
    return true;
}

static void mumu_per_app_cpuinfo_mount() {
    if (!g_mumu_mount_enabled) return;
    if (unshare(CLONE_NEWNS) != 0) {
        LOGE("mumu cpuinfo: unshare failed errno=%d", errno); return;
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        LOGE("mumu cpuinfo: make-private failed errno=%d", errno); return;
    }
    if (mount(kMumuCpuinfoOut, "/proc/cpuinfo", NULL, MS_BIND, NULL) != 0) {
        LOGE("mumu cpuinfo: bind cpuinfo failed errno=%d", errno); return;
    }
    if (mount(NULL, "/proc/cpuinfo", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) != 0) {
        LOGE("mumu cpuinfo: remount ro failed errno=%d", errno); return;
    }
    LOGI("mumu cpuinfo: per-app mount OK");
}



// CPU info is handled by houdini per-app; do NOT bind-mount /proc/cpuinfo here.
// Overriding it conflicts with the houdini bridge and crashes the app (Runtime aborting in libhoudini.so).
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
            ensure_characteristics_property();
            // P1: 展示属性修正仅 flag 存在才启用（默认关闭）
            if (access(kDisplayPropFlag, F_OK) == 0) apply_display_props();
            g_mumu_target = true;
            g_mumu_mount_enabled = (access(kMumuEnableFlag, F_OK) == 0);
            if (g_mumu_mount_enabled && prepare_cpuinfo_template()) {
                // 在 preAppSpecialize（zygote fork child，仍保留 root/cap）执行 mount；
                // post 实测 unshare EPERM（app 进程无 CAP_SYS_ADMIN），故时机必须是 pre。
                mumu_per_app_cpuinfo_mount();
            }
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {}
    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {}
    void postServerSpecialize(const zygisk::ServerSpecializeArgs *) override {}

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
    bool is_target = false;
};

REGISTER_ZYGISK_MODULE(ProfileModule)
