#include <android/log.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

#include "zygisk.hpp"

#define LOG_TAG "NeteaseProfileZygisk"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// Crash evidence from LDPlayer x86_64 + houdini:
//   /system/vendor/lib64/arm64/libc.so (strstr+20)
//   libmsaoaidsec.so+0x20cf4 calls strstr(NULL, ...)
// strstr+20 offset 0xc557c => function entry 0xc5568.
static const uintptr_t ARM64_LIBC_STRSTR_OFFSET = 0xc5568;

static bool g_target = false;

static uint64_t page_base(uint64_t x) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    return x & ~(uint64_t(ps) - 1);
}

static void put32(uint8_t *p, uint32_t v) {
    memcpy(p, &v, 4);
}

static void put64(uint8_t *p, uint64_t v) {
    memcpy(p, &v, 8);
}

static uintptr_t find_map_base(const char *needle) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        unsigned long start = 0, end = 0, offset = 0;
        int n = 0;
        if (sscanf(line, "%lx-%lx %*4s %lx %*x:%*x %*lu %n", &start, &end, &offset, &n) >= 3) {
            const char *path = line + n;
            while (*path == ' ' || *path == '\t') path++;
            if (offset == 0 && strstr(path, needle)) {
                fclose(f);
                return uintptr_t(start);
            }
        }
    }
    fclose(f);
    return 0;
}

static bool patch_strstr(uintptr_t fn) {
    uint8_t *addr = reinterpret_cast<uint8_t *>(fn);
    uint32_t head[2] = {0x58000050u, 0xd61f0200u}; // ldr x16,#8 ; br x16
    uint8_t cur[8] = {0};
    memcpy(cur, addr, 8);
    if (memcmp(cur, head, sizeof(head)) == 0) {
        LOGI("strstr already patched at %llx", (unsigned long long)fn);
        return true;
    }

    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    uint64_t s = page_base(fn);
    uint64_t e = page_base(fn + 16) + uint64_t(ps);
    if (mprotect(reinterpret_cast<void *>(s), size_t(e - s), PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("mprotect RXW failed errno=%d", errno);
        return false;
    }

    uint8_t original[16];
    memcpy(original, addr, 16);

    uint8_t *cave = static_cast<uint8_t *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (cave == MAP_FAILED) {
        LOGE("mmap cave failed errno=%d", errno);
        mprotect(reinterpret_cast<void *>(s), size_t(e - s), PROT_READ | PROT_EXEC);
        return false;
    }

    // ARM64 cave:
    //   stp x29,x30,[sp,#-16]!
    //   cbz x0, null_case
    //   ldp x29,x30,[sp],#16
    //   ldr x16,#8
    //   br x16
    //   .quad original+16
    // null_case:
    //   mov x0,#0
    //   ldp x29,x30,[sp],#16
    //   ret
    put32(cave + 0,  0xa9bf7bfdu);
    put32(cave + 4,  0x340000c0u); // cbz x0, +24 bytes -> null_case
    put32(cave + 8,  0xa8c17bfdu);
    put32(cave + 12, 0x58000050u);
    put32(cave + 16, 0xd61f0200u);
    put64(cave + 20, uint64_t(fn + 16));
    put32(cave + 28, 0xd2800000u);
    put32(cave + 32, 0xa8c17bfdu);
    put32(cave + 36, 0xd65f03c0u);

    memcpy(addr, head, 8);
    put64(addr + 8, uint64_t(cave));

    __builtin___clear_cache(reinterpret_cast<char *>(addr), reinterpret_cast<char *>(addr + 16));
    __builtin___clear_cache(reinterpret_cast<char *>(cave), reinterpret_cast<char *>(cave + 40));

    mprotect(reinterpret_cast<void *>(s), size_t(e - s), PROT_READ | PROT_EXEC);

    LOGI("patched houdini arm64 libc strstr: fn=%llx cave=%llx orig16=%08x",
         (unsigned long long)fn, (unsigned long long)cave, original[0]);
    return true;
}

static void *patch_thread(void *) {
    LOGI("patch thread started");
    for (int i = 0; i < 6000; i++) {
        uintptr_t base = find_map_base("/arm64/libc.so");
        if (base) {
            uintptr_t fn = base + ARM64_LIBC_STRSTR_OFFSET;
            if (patch_strstr(fn)) {
                LOGI("patch done base=%llx", (unsigned long long)base);
                return nullptr;
            }
        }
        usleep(5000);
    }
    LOGE("arm64 libc not found or patch failed");
    return nullptr;
}

class ProfileModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv* env) override {
        this->api = api;
        this->env = env;
        LOGI("onLoad");
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!args || !args->nice_name) return;
        JNIEnv *env = this->env;
        if (!env) return;
        const char *name = env->GetStringUTFChars(args->nice_name, nullptr);
        if (!name) return;
        g_target = strstr(name, "com.netease.cloudmusic") != nullptr;
        env->ReleaseStringUTFChars(args->nice_name, name);
        if (g_target) LOGI("target app detected");
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!g_target) return;
        pthread_t t;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&t, &attr, patch_thread, nullptr) != 0) {
            LOGE("pthread_create failed");
        }
        pthread_attr_destroy(&attr);
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {}
    void postServerSpecialize(const zygisk::ServerSpecializeArgs *) override {}

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
};

REGISTER_ZYGISK_MODULE(ProfileModule)
