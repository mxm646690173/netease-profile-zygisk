#include <android/log.h>
#include <dlfcn.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <string>
#include <unordered_map>

#include "dobby.h"
#include "zygisk.hpp"

#define LOG_TAG "NeteaseProfileZygisk"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static const char* PROFILE_PATH = "/data/local/tmp/lsp_device_profile.json";
static std::unordered_map<std::string, std::string> g_values;
static bool g_loaded = false;
static bool g_hooked = false;

struct prop_info;

using SysPropGetFn = int (*)(const char*, char*);
using SysPropReadFn = int (*)(const prop_info*, char*, char*);
using PropCallback = void (*)(void*, const char*, const char*, uint32_t);
using SysPropReadCallbackFn = void (*)(const prop_info*, PropCallback, void*);

static SysPropGetFn orig_get = nullptr;
static SysPropReadFn orig_read = nullptr;
static SysPropReadCallbackFn orig_read_callback = nullptr;

static std::string findJsonString(const std::string& text, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t p = text.find(needle);
    if (p == std::string::npos) return "";
    p = text.find(':', p + needle.size());
    if (p == std::string::npos) return "";
    p = text.find('"', p + 1);
    if (p == std::string::npos) return "";
    size_t start = p + 1;
    size_t end = text.find('"', start);
    if (end == std::string::npos) return "";
    return text.substr(start, end - start);
}

static void loadProfile() {
    if (g_loaded) return;
    g_loaded = true;

    FILE* f = fopen(PROFILE_PATH, "rb");
    if (!f) {
        LOGE("profile not found: %s", PROFILE_PATH);
        return;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size <= 0 || size > 1024 * 1024) {
        fclose(f);
        LOGE("bad profile size: %ld", size);
        return;
    }
    std::string text(static_cast<size_t>(size), '\0');
    fread(text.data(), 1, text.size(), f);
    fclose(f);

    const char* keys[] = {
        "model", "brand", "device", "product", "board", "hardware",
        "cpuType", "cpuModel", "cpuAbi", "cpuAbiList", "romName", "romManufacturer",
        "fingerprint", "buildId", "baseband", "release", "sdkInt",
        "operator", "operatorName", "countryIso", "language", "timezone"
    };
    for (auto k : keys) {
        std::string v = findJsonString(text, k);
        if (!v.empty()) g_values[k] = v;
    }

    if (g_values.find("cpuAbi") == g_values.end()) g_values["cpuAbi"] = "arm64-v8a";
    if (g_values.find("cpuAbiList") == g_values.end()) g_values["cpuAbiList"] = "arm64-v8a,armeabi-v7a,armeabi";

    LOGI("profile loaded, values=%zu", g_values.size());
}

static const char* spoofValue(const char* name) {
    if (!name) return nullptr;
    auto get = [](const char* k) -> const char* {
        auto it = g_values.find(k);
        return it == g_values.end() ? nullptr : it->second.c_str();
    };

    if (strcmp(name, "ro.product.cpu.abi") == 0) return get("cpuAbi");
    if (strcmp(name, "ro.product.cpu.abilist") == 0) return get("cpuAbiList");
    if (strcmp(name, "ro.product.cpu.abi64") == 0) return "arm64-v8a";
    if (strcmp(name, "ro.product.cpu.abilist64") == 0) return "arm64-v8a";
    if (strcmp(name, "ro.product.cpu.abilist32") == 0) return "armeabi-v7a,armeabi";
    if (strncmp(name, "ro.odm.product.cpu.abi", 22) == 0) return get("cpuAbiList");
    if (strncmp(name, "ro.system.product.cpu.abi", 25) == 0) return get("cpuAbiList");
    if (strncmp(name, "ro.vendor.product.cpu.abi", 25) == 0) return get("cpuAbiList");

    if (strcmp(name, "ro.build.characteristics") == 0) return "phone";
    if (strcmp(name, "ro.boot.qemu") == 0) return "0";
    if (strcmp(name, "ro.kernel.qemu") == 0) return "0";

    if (strcmp(name, "ro.product.model") == 0) return get("model");
    if (strcmp(name, "ro.product.brand") == 0) return get("brand");
    if (strcmp(name, "ro.product.device") == 0) return get("device");
    if (strcmp(name, "ro.product.name") == 0) return get("product");
    if (strcmp(name, "ro.product.board") == 0) return get("board");
    if (strcmp(name, "ro.board.platform") == 0) return get("cpuModel");
    if (strcmp(name, "ro.hardware") == 0) return get("hardware");
    if (strcmp(name, "ro.build.fingerprint") == 0) return get("fingerprint");
    if (strcmp(name, "ro.build.id") == 0) return get("buildId");
    if (strcmp(name, "ro.build.version.release") == 0) return get("release");
    if (strcmp(name, "ro.build.version.sdk") == 0) return get("sdkInt");
    if (strcmp(name, "gsm.version.baseband") == 0) return get("baseband");
    return nullptr;
}

static int my_get(const char* name, char* value) {
    int ret = orig_get(name, value);
    const char* fake = spoofValue(name);
    if (fake && value) {
        strcpy(value, fake);
        return static_cast<int>(strlen(fake));
    }
    return ret;
}

static int my_read(const prop_info* pi, char* name, char* value) {
    int ret = orig_read(pi, name, value);
    const char* fake = spoofValue(name);
    if (fake && value) strcpy(value, fake);
    return ret;
}

struct CallbackCtx {
    PropCallback orig_callback;
    void* orig_cookie;
};

static void wrapped_callback(void* ctxp, const char* name, const char* value, uint32_t serial) {
    auto* ctx = static_cast<CallbackCtx*>(ctxp);
    const char* fake = spoofValue(name);
    ctx->orig_callback(ctx->orig_cookie, name, fake ? fake : value, serial);
}

static void my_read_callback(const prop_info* pi, PropCallback callback, void* cookie) {
    if (!callback) {
        orig_read_callback(pi, callback, cookie);
        return;
    }
    CallbackCtx ctx{callback, cookie};
    orig_read_callback(pi, wrapped_callback, &ctx);
}

static void installHooks() {
    if (g_hooked) return;
    g_hooked = true;
    loadProfile();

    orig_get = reinterpret_cast<SysPropGetFn>(dlsym(RTLD_DEFAULT, "__system_property_get"));
    orig_read = reinterpret_cast<SysPropReadFn>(dlsym(RTLD_DEFAULT, "__system_property_read"));
    orig_read_callback = reinterpret_cast<SysPropReadCallbackFn>(dlsym(RTLD_DEFAULT, "__system_property_read_callback"));

    if (orig_get) DobbyHook(reinterpret_cast<void*>(orig_get), reinterpret_cast<dobby_dummy_func_t>(my_get), reinterpret_cast<dobby_dummy_func_t*>(&orig_get));
    if (orig_read) DobbyHook(reinterpret_cast<void*>(orig_read), reinterpret_cast<dobby_dummy_func_t>(my_read), reinterpret_cast<dobby_dummy_func_t*>(&orig_read));
    if (orig_read_callback) DobbyHook(reinterpret_cast<void*>(orig_read_callback), reinterpret_cast<dobby_dummy_func_t>(my_read_callback), reinterpret_cast<dobby_dummy_func_t*>(&orig_read_callback));

    LOGI("hooks installed");
}

class ProfileModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        this->api = api;
        this->env = env;
        LOGI("onLoad");
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        if (!args || !args->nice_name || !env) return;
        const char* name = env->GetStringUTFChars(args->nice_name, nullptr);
        if (!name) return;
        bool target = strstr(name, "com.netease.cloudmusic") != nullptr;
        env->ReleaseStringUTFChars(args->nice_name, name);
        if (target) {
            installHooks();
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs*) override {}
    void preServerSpecialize(zygisk::ServerSpecializeArgs*) override {}
    void postServerSpecialize(const zygisk::ServerSpecializeArgs*) override {}

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
};

REGISTER_ZYGISK_MODULE(ProfileModule)
