#!/system/bin/sh
SKIPUNZIP=0

set_perm_recursive $MODPATH/zygisk 0755 0755 0755 0755

if [ -d "$MODPATH/lib" ]; then
  rm -rf "$MODPATH/lib"
fi
