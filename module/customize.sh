#!/system/bin/sh
SKIPUNZIP=0

export MODULE_HOT_INSTALL_REQUEST="true"
export MODULE_HOT_RUN_SCRIPT="service.sh"

ui_print "- Installing FuseVeil kernel storage visibility module"

kmi_from_uname() {
  _r="$(uname -r)"
  _branch="$(echo "$_r" | grep -oE 'android[0-9]+' | head -n1)"
  _ver="$(echo "$_r" | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"

  if [ -n "$_branch" ]; then
    echo "${_branch}-${_ver}"
    return
  fi

  _cands=""
  for _c in $(ls "$MODPATH/ko" 2>/dev/null | sed 's/_arm64_fuseveil\.ko$//' | sort -u); do
    [ "${_c#*-}" = "$_ver" ] && _cands="$_cands $_c"
  done
  _cands="${_cands# }"
  [ "$(echo "$_cands" | wc -w)" -gt 1 ] && ui_print "! $(uname -r) fits $_cands; taking the first"
  echo "${_cands%% *}"
}

KMI="$(kmi_from_uname)"
if [ -z "$KMI" ] && command -v ksud >/dev/null 2>&1; then
  KMI="$(ksud boot-info current-kmi 2>/dev/null)"
fi

SRC=""
[ -n "$KMI" ] && [ -f "$MODPATH/ko/${KMI}_arm64_fuseveil.ko" ] && SRC="$MODPATH/ko/${KMI}_arm64_fuseveil.ko"

if [ -n "$SRC" ]; then
  cp -f "$SRC" "$MODPATH/ko/fuseveil.ko"
  for f in "$MODPATH"/ko/*_arm64_fuseveil.ko; do
    [ -e "$f" ] && rm -f "$f"
  done
  ui_print "- Matched KMI: $(uname -r) -> $(basename "$SRC")"
else
  _want_ver="$(uname -r | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"
  for _f in "$MODPATH"/ko/*-"$_want_ver"_arm64_fuseveil.ko; do
    [ -e "$_f" ] || continue
    cp -f "$_f" "$MODPATH/ko/fuseveil.ko.try"
    break
  done
  ui_print "! No matching .ko for $(uname -r) (KMI ${KMI:-unknown})."
  ui_print "! Available KMIs: $(ls "$MODPATH/ko" 2>/dev/null | tr '\n' ' ')"
  ui_print "! Build a matching .ko with kernel/build_ddk.sh or report your uname -r."
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in "$MODPATH"/*.sh "$MODPATH"/scripts/*.sh; do
  [ -e "$f" ] && chmod 0755 "$f"
done
[ -f "$MODPATH/bin/fvctl" ] && chmod 0755 "$MODPATH/bin/fvctl"
[ -f "$MODPATH/ko/fuseveil.ko" ] && chmod 0644 "$MODPATH/ko/fuseveil.ko"
