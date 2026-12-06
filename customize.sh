#!/system/bin/sh
# Copy clean ARM64 cpuinfo (SM8750) to stable path for Zygisk bind-mount.
cp -f "$MODPATH/cpuinfo_arm64_clean" /data/local/tmp/cpuinfo_arm64_clean
chmod 0644 /data/local/tmp/cpuinfo_arm64_clean
