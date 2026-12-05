Netease Profile Zygisk

给网易云音乐进程提供 Native 层系统属性伪装辅助模块。

设计原则

不替换现有 LSP 模块。LSP 继续负责 Java 层、JNI 边界、OnePass、MobSec Java getter。本 Zygisk 模块只负责 Native 层 __system_property_get / __system_property_read / __system_property_read_callback，让 Native 代码也读到 profile 中的系统属性。

数据源

与 LSP 共读：/data/local/tmp/lsp_device_profile.json

目标进程

只在进程名包含 com.netease.cloudmusic 时安装 hook。

构建

推送到 GitHub 后，GitHub Actions 自动构建 netease_profile_zygisk.zip。Magisk/KernelSU 安装该 zip 后重启。

重要说明

本模块不会 resetprop 修改全局 ABI 属性，避免 x86_64 + houdini 环境因 ABI 被改成 arm64 而崩溃。在 x86_64 + houdini 模拟器上，模块覆盖 x86_64 native 层属性读取；ARM so 通过 houdini 的内部读取路径是否全部覆盖，需要运行时验证。
