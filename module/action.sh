#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
SYNC="$MODDIR/scripts/sync.sh"
CTL="$MODDIR/bin/fvctl"

echo "=== FuseVeil Action ==="
if ! lsmod 2>/dev/null | grep -qw fuseveil; then
  echo "- Kernel module not loaded; loading now..."
  sh "$MODDIR/service.sh" --no-bg
fi

if [ -x "$SYNC" ]; then
  echo "- Re-applying saved configuration..."
  sh "$SYNC" apply
fi

if [ -x "$CTL" ]; then
  echo "- Kernel status:"
  "$CTL" status
fi
