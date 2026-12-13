#include <android/log.h>
#include <atomic>
#include <cerrno>
#include <dlfcn.h>
#include <time.h>
#include <sys/types.h>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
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
static const char kProcfsEmptyFlag[] = "/data/local/tmp/enable_procfs_return_empty";
static const char kProcfsObserveFlag[] = "/data/local/tmp/enable_procfs_observe";
static std::atomic<bool> g_procfs_hook_on{false};
#if defined(__x86_64__)
// ---- procfs fopen inline hook (x86_64 only, opt-in via kProcfsEmptyFlag) ----
// NOTE: no ucontext/REG_RAX/greg_t is used here. If abort-signal inspection is
//       added later, keep every REG_RAX/greg_t reference inside this guard.
//       The trampoline uses an absolute indirect jmp through a static slot, so it
//       preserves RAX (no register is clobbered before reaching the original code).
typedef FILE *(*fopen_t)(const char *, const char *);

static fopen_t g_orig_fopen = nullptr;
static fopen_t g_orig_fopen_trampoline = nullptr;
static uint8_t g_fopen_backup[16];
static size_t g_fopen_patch_len = 12;  // proven boundary: 12 (pattern A) or 13 (pattern B)
static uint8_t *g_fopen_trampoline_mem = nullptr;
static uintptr_t g_fopen_resume_addr = 0;  // absolute jump slot, never clobbers RAX
static bool g_procfs_hook_installed = false;
static bool g_procfs_arm64_guest = false;
static time_t g_procfs_log_at = 0;
static int g_target_guest_log_burst = 0;      // TARGET_GUEST logs in current window
static time_t g_target_guest_log_window = 0;  // window start (seconds)

static inline bool procfs_path_is_target(const char *path) {
    return strcmp(path, "/proc/self/maps") == 0 ||
           strcmp(path, "/proc/mounts") == 0 ||
           strcmp(path, "/proc/self/mounts") == 0 ||
           strstr(path, "mountinfo") != nullptr;
}

static inline void procfs_log_rate_limited(const char *event, const char *path) {
    time_t now = time(nullptr);
    if (now - g_procfs_log_at < 2) return;
    g_procfs_log_at = now;
    LOGI("%s pid=%d tid=%d path=%s", event, getpid(), gettid(), path ? path : "(null)");
}

// ---- Address-region pre-collection (install window, single-threaded only) ----
// proxy_fopen NEVER reads /proc/self/maps; all regions are cached once here.
enum ProcfsRegionClass {
    RC_TARGET_GUEST = 0,
    RC_HOUDINI_LIBNB,
    RC_JAVAHELPER,
    RC_DOBBY_LSPOSED,
    RC_COUNT
};

struct ProcfsRegion {
    uintptr_t start;
    uintptr_t end;
    char path[160];
};

static ProcfsRegion g_procfs_regions[RC_COUNT][8];
static int g_procfs_region_counts[RC_COUNT] = {0, 0, 0, 0};
static const char *const g_procfs_class_names[RC_COUNT] = {
    "TARGET_GUEST", "HOUDINI_LIBNB", "JAVAHELPER", "DOBBY_LSPOSED"
};

static ProcfsRegionClass procfs_region_classify_path(const char *path) {
    if (path == nullptr) return RC_COUNT;
    if (strstr(path, "/lib/arm64/") != nullptr &&
        (strstr(path, "libnetdev") != nullptr ||
         strstr(path, "libnetmobsec") != nullptr ||
         strstr(path, "libmsaoaidsec") != nullptr)) {
        return RC_TARGET_GUEST;
    }
    if (strstr(path, "libhoudini.so") != nullptr || strstr(path, "libnb.so") != nullptr)
        return RC_HOUDINI_LIBNB;
    if (strstr(path, "libjavahelper.so") != nullptr)
        return RC_JAVAHELPER;
    if (strstr(path, "libriru") != nullptr || strstr(path, "lsposed") != nullptr ||
        strstr(path, "dobby") != nullptr || strstr(path, "/data/adb/modules") != nullptr) {
        return RC_DOBBY_LSPOSED;
    }
    return RC_COUNT;
}

static void procfs_parse_map_line(char *line) {
    char *dash = strchr(line, '-');
    if (dash == nullptr) return;
    *dash = '\0';
    uintptr_t start = static_cast<uintptr_t>(strtoull(line, nullptr, 16));
    char *p = dash + 1;
    while (*p && *p != ' ') ++p; while (*p == ' ') ++p;  // end
    while (*p && *p != ' ') ++p; while (*p == ' ') ++p;  // perms
    while (*p && *p != ' ') ++p; while (*p == ' ') ++p;  // offset
    while (*p && *p != ' ') ++p; while (*p == ' ') ++p;  // dev
    while (*p && *p != ' ') ++p; while (*p == ' ') ++p;  // inode
    if (*p == '\0') return;
    ProcfsRegionClass cls = procfs_region_classify_path(p);
    if (cls == RC_COUNT) return;
    int &cnt = g_procfs_region_counts[cls];
    if (cnt >= 8) return;
    ProcfsRegion &r = g_procfs_regions[cls][cnt];
    r.start = start;
    r.end = static_cast<uintptr_t>(strtoull(dash + 1, nullptr, 16));
    strncpy(r.path, p, sizeof(r.path) - 1);
    r.path[sizeof(r.path) - 1] = '\0';
    ++cnt;
}

static void procfs_collect_regions() {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[8192];
    char line[512];
    size_t line_len = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; ++i) {
            char c = buf[i];
            if (c == '\n') {
                line[line_len] = '\0';
                procfs_parse_map_line(line);
                line_len = 0;
            } else if (line_len + 1 < sizeof(line)) {
                line[line_len++] = c;
            }
        }
    }
    if (line_len > 0) { line[line_len] = '\0'; procfs_parse_map_line(line); }
    close(fd);
    int total = 0;
    for (int c = 0; c < RC_COUNT; ++c) total += g_procfs_region_counts[c];
    LOGI("procfs observe: pre-collected %d address regions", total);
}

static const char *procfs_classify_ra(uintptr_t a, const char **so_out, unsigned long *off_out) {
    for (int cls = 0; cls < RC_COUNT; ++cls) {
        for (int i = 0; i < g_procfs_region_counts[cls]; ++i) {
            const ProcfsRegion &r = g_procfs_regions[cls][i];
            if (a >= r.start && a < r.end) {
                *so_out = r.path;
                *off_out = static_cast<unsigned long>(a - r.start);
                return g_procfs_class_names[cls];
            }
        }
    }
    Dl_info di;
    if (dladdr(reinterpret_cast<void *>(a), &di) != 0 && di.dli_fname != nullptr) {
        *so_out = di.dli_fname;
        *off_out = static_cast<unsigned long>(a - reinterpret_cast<uintptr_t>(di.dli_fbase));
        const char *f = di.dli_fname;
        if (strstr(f, "libc.so") != nullptr || strstr(f, "libart.so") != nullptr) return "ART_LIBC";
        if (strstr(f, "libhoudini.so") != nullptr || strstr(f, "libnb.so") != nullptr) return "HOUDINI_LIBNB";
        if (strstr(f, "libjavahelper.so") != nullptr) return "JAVAHELPER";
        if (strstr(f, "libriru") != nullptr || strstr(f, "lsposed") != nullptr ||
            strstr(f, "dobby") != nullptr || strstr(f, "/data/adb/modules") != nullptr) return "DOBBY_LSPOSED";
        if (strstr(f, "/data/app/") != nullptr) return "TARGET_HOST_NATIVE";
        return "UNKNOWN_ANON";
    }
    *so_out = "?";
    *off_out = 0;
    return "UNKNOWN_ANON";
}

// noinline + volatile RA slots: keep the 6 frame levels stable under -O.
__attribute__((noinline)) static void procfs_log_observe(const char *pathname) {
    volatile void *ras[6];
    ras[0] = __builtin_return_address(0);
    ras[1] = __builtin_return_address(1);
    ras[2] = __builtin_return_address(2);
    ras[3] = __builtin_return_address(3);
    ras[4] = __builtin_return_address(4);
    ras[5] = __builtin_return_address(5);

    const char *cls[6];
    const char *so[6];
    unsigned long offs[6];
    bool has_target_guest = false;
    for (int i = 0; i < 6; ++i) {
        uintptr_t a = reinterpret_cast<uintptr_t>(ras[i]);
        cls[i] = procfs_classify_ra(a, &so[i], &offs[i]);
        if (strcmp(cls[i], "TARGET_GUEST") == 0) has_target_guest = true;
    }

    time_t now = time(nullptr);
    if (has_target_guest) {
        // TARGET_GUEST: hard cap 5 logs per 2-second window (new window resets burst).
        if (now != g_target_guest_log_window) {
            g_target_guest_log_window = now;
            g_target_guest_log_burst = 0;
        }
        if (g_target_guest_log_burst >= 5) return;
        ++g_target_guest_log_burst;
    } else {
        // Ordinary logs: unchanged 2-second gate.
        if (now - g_procfs_log_at < 2) return;
        g_procfs_log_at = now;
    }

    char tname[16] = {0};
    if (prctl(PR_GET_NAME, tname, 0UL, 0UL, 0UL) != 0) tname[0] = '\0';

    char buf[1024];
    size_t cap = sizeof(buf);
    int w = snprintf(buf, cap, "PROCFS_OBSERVE2 tid=%d path=%s",
                     gettid(), pathname ? pathname : "(null)");
    size_t used = (w > 0 && static_cast<size_t>(w) < cap) ? static_cast<size_t>(w) : cap - 1;
    for (int i = 0; i < 6 && used < cap - 1; ++i) {
        w = snprintf(buf + used, cap - used, " [ra%d=%p cls=%s so=%s off=%#lx]",
                     i, (void *)ras[i], cls[i], so[i], offs[i]);
        if (w <= 0) break;
        if (static_cast<size_t>(w) >= cap - used) { used = cap - 1; break; }
        used += static_cast<size_t>(w);
    }
    if (used < cap - 1) snprintf(buf + used, cap - used, " thread=%s", tname);
    LOGI("%s", buf);
}

extern "C" FILE *proxy_fopen(const char *pathname, const char *mode);

// P0-4: ARM64 guest (houdini) detection, run once in install (single-thread window).
static bool procfs_is_houdini_guest() {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[4096];
    ssize_t n;
    bool found = false;
    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = '\0';
        if (strstr(buf, "houdini") != nullptr) { found = true; break; }
    }
    close(fd);
    return found;
}

static bool procfs_hook_one(uintptr_t target, uintptr_t proxy, uint8_t *backup,
                            uint8_t **trampoline_mem_out) {
    if (target == 0 || proxy == 0 || backup == nullptr || trampoline_mem_out == nullptr) return false;

    const size_t len = g_fopen_patch_len;  // proven by procfs_entry_boundary_valid()
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return false;
    uintptr_t page = target & ~static_cast<uintptr_t>(page_size - 1);
    size_t protected_len = static_cast<size_t>(page_size);
    if (target - page + len > static_cast<uintptr_t>(page_size)) {
        protected_len += static_cast<size_t>(page_size);
    }

    void *trampoline = mmap(nullptr, static_cast<size_t>(page_size), PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (trampoline == MAP_FAILED) {
        LOGE("procfs hook: trampoline mmap failed errno=%d", errno);
        return false;
    }

    uint8_t *out = static_cast<uint8_t *>(trampoline);
    memcpy(backup, reinterpret_cast<const void *>(target), len);
    memcpy(out, backup, len);
    g_fopen_resume_addr = target + len;
    // ff 25 00 00 00 00: jmp qword ptr [rip+0]; next 8 bytes: absolute resume addr.
    // Unlike movabs rax,<addr> + jmp rax, this preserves RAX across the trampoline.
    // Trampoline layout: [len original bytes][ff 25 00 00 00 00][abs64] = len + 14.
    out[len]     = 0xff;
    out[len + 1] = 0x25;
    out[len + 2] = 0x00;
    out[len + 3] = 0x00;
    out[len + 4] = 0x00;
    out[len + 5] = 0x00;
    for (int i = 0; i < 8; ++i) out[len + 6 + i] = static_cast<uint8_t>(g_fopen_resume_addr >> (i * 8));

    if (mprotect(reinterpret_cast<void *>(page), protected_len,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("procfs hook: mprotect failed errno=%d", errno);
        munmap(trampoline, static_cast<size_t>(page_size));
        return false;
    }

    // Entry patch: 12-byte movabs rax,proxy + jmp rax; pad to len with NOPs
    // (only relevant for pattern B where len == 13).
    uint8_t patch[16] = {0};
    patch[0] = 0x48;
    patch[1] = 0xb8;
    for (int i = 0; i < 8; ++i) patch[2 + i] = static_cast<uint8_t>(proxy >> (i * 8));
    patch[10] = 0xff;
    patch[11] = 0xe0;
    for (size_t i = 12; i < len; ++i) patch[i] = 0x90;
    memcpy(reinterpret_cast<void *>(target), patch, len);
    __builtin___clear_cache(reinterpret_cast<char *>(target), reinterpret_cast<char *>(target + len));
    __builtin___clear_cache(reinterpret_cast<char *>(out), reinterpret_cast<char *>(out + len + 14));

    *trampoline_mem_out = out;
    return true;
}

// P0: conservative instruction-boundary validation without capstone.
// CMakeLists links only "log" (no capstone), so we whitelist exact prologue
// byte patterns whose instruction boundaries are manually verified.
// Any unrecognized prologue => SKIP (fail-open, fopen untouched).
// Verified pattern A (offset 12) on x86_64:
//   f3 0f 1e fa  endbr64          (4 bytes)  -> 4
//   55           push rbp         (1 byte)   -> 5
//   48 89 e5     mov rbp, rsp     (3 bytes)  -> 8
//   48 83 ec XX  sub rsp, imm8    (4 bytes)  -> 12  (XX = imm8, wildcard)
// Verified pattern B (offset 13), observed on device libc.so:
//   55           push rbp         (1 byte)   -> 1
//   48 89 e5     mov rbp, rsp     (3 bytes)  -> 4
//   41 57        push r15         (2 bytes)  -> 6
//   41 56        push r14         (2 bytes)  -> 8
//   53           push rbx         (1 byte)   -> 9
//   48 83 ec XX  sub rsp, imm8    (4 bytes)  -> 13  (XX = imm8, wildcard)
static bool procfs_entry_boundary_valid(uintptr_t target) {
    uint8_t e[16];
    memcpy(e, reinterpret_cast<const void *>(target), sizeof(e));
    LOGI("procfs hook: fopen entry[0..15]=%02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
         e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7],
         e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15]);
    const bool patA =
        e[0] == 0xf3 && e[1] == 0x0f && e[2] == 0x1e && e[3] == 0xfa &&
        e[4] == 0x55 &&
        e[5] == 0x48 && e[6] == 0x89 && e[7] == 0xe5 &&
        e[8] == 0x48 && e[9] == 0x83 && e[10] == 0xec;  // e[11] = imm8 wildcard
    const bool patB =
        e[0] == 0x55 &&
        e[1] == 0x48 && e[2] == 0x89 && e[3] == 0xe5 &&
        e[4] == 0x41 && e[5] == 0x57 &&
        e[6] == 0x41 && e[7] == 0x56 &&
        e[8] == 0x53 &&
        e[9] == 0x48 && e[10] == 0x83 && e[11] == 0xec;  // e[12] = imm8 wildcard
    if (patA) {
        g_fopen_patch_len = 12;
        LOGI("procfs hook: entry boundary proven at offset 12 (pattern A)");
        return true;
    }
    if (patB) {
        g_fopen_patch_len = 13;
        LOGI("procfs hook: entry boundary proven at offset 13 (pattern B)");
        return true;
    }
    LOGE("procfs hook: entry bytes not in known-safe boundary whitelist, SKIP");
    return false;
}

static void install_procfs_hook() {
    if (g_procfs_hook_installed) return;

    // Pre-collect address regions once in the single-threaded install window.
    // proxy_fopen never reads /proc/self/maps.
    procfs_collect_regions();

    // P0-4: houdini / ARM64 guest -> whitelist passthrough, do not patch anything.
    g_procfs_arm64_guest = procfs_is_houdini_guest();
    if (g_procfs_arm64_guest) {
        LOGI("procfs hook: houdini/ARM64 guest detected, SKIP (whitelist passthrough)");
        return;
    }

    // P0-2: resolve fopen from libc.so explicitly; verify it lives in the libc mapping.
    void *libc = dlopen("libc.so", RTLD_NOW);
    if (libc == nullptr) {
        LOGE("procfs hook: dlopen libc.so failed, SKIP");
        return;
    }
    void *sym = dlsym(libc, "fopen");
    if (sym == nullptr) {
        LOGE("procfs hook: dlsym fopen failed, SKIP");
        return;
    }
    Dl_info info;
    if (dladdr(sym, &info) == 0 || info.dli_fname == nullptr ||
        strstr(info.dli_fname, "libc.so") == nullptr) {
        LOGE("procfs hook: fopen not in libc mapping, SKIP");
        return;
    }
    g_orig_fopen = reinterpret_cast<fopen_t>(sym);

    // P0: prove the patch length is on a whole-instruction boundary BEFORE any
    // mprotect/patch. Cannot prove => SKIP (fail-open, fopen untouched).
    if (!procfs_entry_boundary_valid(reinterpret_cast<uintptr_t>(g_orig_fopen))) {
        return;
    }

    if (!procfs_hook_one(reinterpret_cast<uintptr_t>(g_orig_fopen),
                         reinterpret_cast<uintptr_t>(&proxy_fopen),
                         g_fopen_backup, &g_fopen_trampoline_mem)) {
        LOGE("procfs hook: install fopen failed, SKIP");
        g_orig_fopen = nullptr;  // full rollback: target was never patched
        return;
    }
    g_orig_fopen_trampoline = reinterpret_cast<fopen_t>(g_fopen_trampoline_mem);
    g_procfs_hook_installed = true;
    LOGI("procfs hook: installed fopen inline hook");
}

extern "C" FILE *proxy_fopen(const char *pathname, const char *mode) {
    fopen_t orig = g_orig_fopen_trampoline;
    if (orig == nullptr) {
        // fail-open: trampoline not ready, call real libc fopen (still unpatched)
        return g_orig_fopen ? g_orig_fopen(pathname, mode) : nullptr;
    }
    if (!g_procfs_hook_on.load(std::memory_order_acquire) || pathname == nullptr) {
        return orig(pathname, mode);
    }
    if (g_procfs_arm64_guest) {
        // Whitelist SKIP keeps its own log; observation still passes through.
        procfs_log_rate_limited("PROCFS_WHITELIST_SKIP", pathname);
        return orig(pathname, mode);
    }
    if (procfs_path_is_target(pathname)) {
        // Enhanced observation: multi-level RA + region classes, NEVER alter result.
        procfs_log_observe(pathname);
        return orig(pathname, mode);
    }
    if (strncmp(pathname, "/proc/", 6) == 0) procfs_log_rate_limited("PROCFS_SEEN", pathname);
    return orig(pathname, mode);
}
#endif  // defined(__x86_64__)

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
#if defined(__x86_64__)
            // Both flags required: return-empty behavior is gone; observe-only hook.
            // Only kProcfsEmptyFlag present => no install (avoids old Dobby crash).
            if (access(kProcfsEmptyFlag, F_OK) == 0 &&
                access(kProcfsObserveFlag, F_OK) == 0) {
                install_procfs_hook();
                if (g_procfs_hook_installed) {
                    g_procfs_hook_on.store(true);
                    LOGI("procfs observe: both flags on, fopen hook active (pre)");
                } else {
                    LOGE("procfs observe: install failed, SKIP");
                }
            }
#endif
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
