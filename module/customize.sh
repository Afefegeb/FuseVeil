#!/system/bin/sh
SKIPUNZIP=0

export MODULE_HOT_INSTALL_REQUEST="true"
export MODULE_HOT_RUN_SCRIPT="service.sh"

ui_print "- Installing FuseVeil kernel storage visibility module"

detect_kmi() {
  _r="$(uname -r)"
  _ver="$(echo "$_r" | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"
  _branch="$(echo "$_r" | grep -oE 'android[0-9]+' | head -n1)"

  # 1. Exact androidXX-Y.Z in uname -r
  if [ -n "$_branch" ] && [ -n "$_ver" ]; then
    echo "${_branch}-${_ver}"
    return
  fi

  # 2. Authoritative KSU boot-info current-kmi
  if command -v ksud >/dev/null 2>&1; then
    _ksu_kmi="$(ksud boot-info current-kmi 2>/dev/null | grep -oE 'android[0-9]+-[0-9]+\.[0-9]+' | head -n1)"
    if [ -n "$_ksu_kmi" ]; then
      echo "$_ksu_kmi"
      return
    fi
  fi

  # 3. Check /proc/version for androidXX branch tag
  _pbranch="$(grep -oE 'android[0-9]+' /proc/version 2>/dev/null | head -n1)"
  if [ -n "$_pbranch" ] && [ -n "$_ver" ]; then
    echo "${_pbranch}-${_ver}"
    return
  fi

  # 4. If exactly one packaged KMI matches major.minor (e.g. 6.1/6.6/6.12/6.18), use it
  _cands=""
  for _c in $(ls "$MODPATH/ko" 2>/dev/null | sed 's/_arm64_fuseveil\.ko$//' | sort -u); do
    [ "${_c#*-}" = "$_ver" ] && _cands="$_cands $_c"
  done
  _cands="${_cands# }"
  if [ "$(echo "$_cands" | wc -w)" -eq 1 ]; then
    echo "$_cands"
    return
  fi

  # 5. Disambiguate multi-branch versions (5.10 / 5.15) via SDK level; never guess blindly
  _sdk="$(getprop ro.build.version.sdk 2>/dev/null)"
  _sdk_branch=""
  case "$_sdk" in
    31|32) _sdk_branch="android12" ;;
    33)    _sdk_branch="android13" ;;
    34)    _sdk_branch="android14" ;;
    35)    _sdk_branch="android15" ;;
    36)    _sdk_branch="android16" ;;
    37)    _sdk_branch="android17" ;;
  esac
  if [ -n "$_sdk_branch" ] && [ -n "$_ver" ] && [ -f "$MODPATH/ko/${_sdk_branch}-${_ver}_arm64_fuseveil.ko" ]; then
    ui_print "! Non-standard uname -r ($_r); inferred KMI ${_sdk_branch}-${_ver} from SDK $_sdk"
    echo "${_sdk_branch}-${_ver}"
    return
  fi

  echo ""
}

KMI="$(detect_kmi)"

# Clear any stale boot-guard marker from an older install on upgrade
rm -f /data/adb/fuseveil/.boot_guard 2>/dev/null

SRC=""
[ -n "$KMI" ] && [ -f "$MODPATH/ko/${KMI}_arm64_fuseveil.ko" ] && SRC="$MODPATH/ko/${KMI}_arm64_fuseveil.ko"

if [ -n "$SRC" ]; then
  cp -f "$SRC" "$MODPATH/ko/fuseveil.ko"
  for f in "$MODPATH"/ko/*_arm64_fuseveil.ko; do
    [ -e "$f" ] && rm -f "$f"
  done
  if [ -d "$MODPATH/kshunt" ]; then
    for f in "$MODPATH"/kshunt/kshunt-*.ko; do
      [ -e "$f" ] || continue
      [ "$(basename "$f")" = "kshunt-${KMI}.ko" ] || rm -f "$f"
    done
  fi
  ui_print "- Matched KMI: $(uname -r) -> $(basename "$SRC")"
else
  for f in "$MODPATH"/ko/*_arm64_fuseveil.ko "$MODPATH"/kshunt/kshunt-*.ko; do
    [ -e "$f" ] && rm -f "$f"
  done
  ui_print "! No verified matching .ko for $(uname -r) (detected KMI: ${KMI:-unknown})."
  ui_print "! Refusing to install an unverified .ko to prevent bootloop."
  ui_print "! Report your uname -r or build a matching .ko via kernel/build_ddk.sh."
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in "$MODPATH"/*.sh "$MODPATH"/scripts/*.sh; do
  [ -e "$f" ] && chmod 0755 "$f"
done
[ -f "$MODPATH/bin/fvctl" ] && chmod 0755 "$MODPATH/bin/fvctl"
[ -f "$MODPATH/ko/fuseveil.ko" ] && chmod 0644 "$MODPATH/ko/fuseveil.ko"
for f in "$MODPATH"/kshunt/*.ko; do
  [ -e "$f" ] && chmod 0644 "$f"
done
