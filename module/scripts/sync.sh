#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# FuseVeil configuration manager & package-to-UID compiler bridge.

PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=$(cd "${0%/*}/.." && pwd)
CTL="$MODDIR/bin/fvctl"
CFG_DIR="/data/adb/fuseveil"
CFG_FILE="$CFG_DIR/config.ini"
COMPILED_FILE="$CFG_DIR/compiled.ini"
PKG_LIST="/data/system/packages.list"

mkdir -p "$CFG_DIR" 2>/dev/null

ensure_default_config() {
  [ -f "$CFG_FILE" ] && return 0
  cat > "$CFG_FILE" <<'EOF'
# FuseVeil Configuration
enabled=1
hide_all_root=0
hide_all_public=0
unicode_android_guard=1
casefold_match=1
strip_ignorables=1
mutation_guard=1
timing_mask=1

[exempt_root]
Android
DCIM
Document
Download
Movies
Pictures

[exempt_public]
Android
DCIM
Document
Download
Movies
Pictures

[global_targets]
su
daemonsu

[global_packages]
com.eltavine.duckdetector

[pkg:com.eltavine.duckdetector]
MT2
xinhao
EOF
}

compile_config() {
  ensure_default_config
  awk -v pkgfile="$PKG_LIST" '
    BEGIN {
      # Storage core packages must never enter hide rules (prevents FUSE self-deadlock)
      blocked_pkg["com.android.providers.media.module"] = 1
      blocked_pkg["com.google.android.providers.media.module"] = 1
      blocked_pkg["com.android.providers.media"] = 1
      blocked_pkg["com.android.externalstorage"] = 1
      blocked_pkg["com.android.mtp"] = 1
      if (pkgfile != "") {
        while ((getline line < pkgfile) > 0) {
          n = split(line, f, /[ \t]+/)
          if (n >= 2 && f[2] ~ /^[0-9]+$/) {
            pkg_uid[f[1]] = f[2]
            if (f[1] in blocked_pkg) {
              blocked_uid[f[2]] = 1
            }
          }
        }
        close(pkgfile)
      }
      sec = "top"
    }
    {
      sub(/\r$/, "")
      raw = $0
      gsub(/^[ \t]+|[ \t]+$/, "", raw)
      if (raw == "" || substr(raw, 1, 1) == "#" || substr(raw, 1, 1) == ";") next

      if (substr(raw, 1, 1) == "[" && substr(raw, length(raw), 1) == "]") {
        name = substr(raw, 2, length(raw) - 2)
        if (name == "global_packages") {
          sec = "global_packages"
          print "[global_uids]"
        } else if (substr(name, 1, 4) == "pkg:") {
          pkg = substr(name, 5)
          if (!(pkg in blocked_pkg) && (pkg in pkg_uid) && !(pkg_uid[pkg] in blocked_uid)) {
            sec = "pkg_resolved"
            print "[uid:" pkg_uid[pkg] "]"
          } else {
            sec = "pkg_missing"
          }
        } else if (substr(name, 1, 4) == "uid:") {
          u = substr(name, 5)
          sub(/:.*$/, "", u)
          if ((u in blocked_uid) || (u + 0) < 10000) {
            sec = "pkg_missing"
          } else {
            sec = "passthrough"
            print raw
          }
        } else {
          sec = "passthrough"
          print raw
        }
        next
      }

      if (sec == "global_packages") {
        if (raw ~ /^[0-9]+(:exact)?$/) {
          u = raw
          sub(/:.*$/, "", u)
          if (!(u in blocked_uid) && (u + 0) >= 10000) {
            print raw
          }
        } else if (!(raw in blocked_pkg) && (raw in pkg_uid) && !(pkg_uid[raw] in blocked_uid)) {
          print pkg_uid[raw]
        }
      } else if (sec == "pkg_missing") {
        next
      } else {
        print raw
      }
    }
  ' "$CFG_FILE" > "$COMPILED_FILE"
}

cmd_apply() {
  compile_config
  if [ ! -x "$CTL" ]; then
    echo '{"ok":false,"error":"fvctl_missing"}'
    return 1
  fi
  _out="$("$CTL" apply "$COMPILED_FILE")"
  _rc=$?
  if [ "$_rc" -eq 0 ]; then
    _ss_pid="$(pidof system_server 2>/dev/null | awk '{print $1}')"
    "$CTL" sync-iso "${_ss_pid:-0}" "$PKG_LIST" >/dev/null 2>&1 || true
  fi
  printf '%s\n' "$_out"
  return "$_rc"
}

cmd_get_config() {
  ensure_default_config
  cat "$CFG_FILE"
}

cmd_reset_default() {
  rm -f "$CFG_FILE"
  ensure_default_config
  cmd_apply
}

cmd_list_apps() {
  # Emit lines: package|uid|is_system
  # Prefer authoritative `pm list packages -s` for system classification; fall back
  # to exact SELinux seinfo token matching in /data/system/packages.list.
  if [ -r "$PKG_LIST" ]; then
    _sys_list=""
    if command -v pm >/dev/null 2>&1; then
      _sys_list="$(pm list packages -s 2>/dev/null | sed 's/^package://')"
    fi
    awk -v syslist="$_sys_list" '
      BEGIN {
        n = split(syslist, arr, /\r?\n/)
        for (i = 1; i <= n; i++) {
          if (arr[i] != "") sys_pkg[arr[i]] = 1
        }
        has_pm = (length(syslist) > 0)
      }
      NF >= 4 && $2 ~ /^[0-9]+$/ {
        uid = $2 + 0
        if (uid >= 10000 && uid < 90000) {
          if (has_pm) {
            is_sys = ($1 in sys_pkg) ? 1 : 0
          } else {
            se = (NF >= 5) ? $5 : ""
            is_sys = (se ~ /^(platform|system_app|privapp|release)(:|$)/) ? 1 : 0
          }
          print $1 "|" uid "|" is_sys
        }
      }
    ' "$PKG_LIST" | sort -u
  fi
}

json_esc() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\r\n'
}

cmd_env_info() {
  _kern="$(json_esc "$(uname -r 2>/dev/null)")"
  _model="$(json_esc "$(getprop ro.product.model 2>/dev/null)")"
  _brand="$(json_esc "$(getprop ro.product.brand 2>/dev/null)")"
  _rel="$(json_esc "$(getprop ro.build.version.release 2>/dev/null)")"
  _sdk="$(json_esc "$(getprop ro.build.version.sdk 2>/dev/null)")"
  _bpf="$(json_esc "$(getprop ro.fuse.bpf.is_running 2>/dev/null)")"
  _iso="$(json_esc "$(getprop persist.sys.vold_app_data_isolation_enabled 2>/dev/null)")"
  _sdf="$(json_esc "$(getprop external_storage.sdcardfs.enabled 2>/dev/null)")"
  _ver="$(json_esc "$(grep '^version=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2)")"
  _vc="$(json_esc "$(grep '^versionCode=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2)")"
  printf '{"version":"%s","versionCode":"%s","kernel":"%s","device":"%s %s","android":"Android %s (API %s)","fuse_bpf":"%s","vold_isolation":"%s","sdcardfs":"%s"}\n' \
    "$_ver" "$_vc" "$_kern" "$_brand" "$_model" "$_rel" "$_sdk" \
    "${_bpf:-unknown}" "${_iso:-unknown}" "${_sdf:-unknown}"
}

cmd_watch_iso() {
  _pid_file="$CFG_DIR/.iso_watch.pid"
  if [ -r "$_pid_file" ]; then
    _old_pid="$(cat "$_pid_file" 2>/dev/null | tr -dc '0-9')"
    if [ -n "$_old_pid" ] && kill -0 "$_old_pid" 2>/dev/null; then
      if tr '\0' ' ' < "/proc/$_old_pid/cmdline" 2>/dev/null | grep -q "watch-iso"; then
        return 0
      fi
    fi
  fi

  printf '%s\n' "$$" > "$_pid_file" 2>/dev/null
  trap 'rm -f "$_pid_file" 2>/dev/null' EXIT INT TERM

  _last_sig=""
  while :; do
    [ -f "$MODDIR/disable" ] && break
    [ -x "$CTL" ] || break
    if [ ! -d /sys/module/fuseveil ] && ! lsmod 2>/dev/null | grep -qw fuseveil; then
      break
    fi

    _pkg_meta="$(stat -c '%Y:%s' "$PKG_LIST" 2>/dev/null)"
    _ss_pid="$(pidof system_server 2>/dev/null | awk '{print $1}')"
    _sig="${_pkg_meta}|${_ss_pid}"
    if [ -n "$_ss_pid" ] && [ "$_sig" != "$_last_sig" ]; then
      if "$CTL" sync-iso "$_ss_pid" "$PKG_LIST" >/dev/null 2>&1; then
        _last_sig="$_sig"
      fi
    fi
    sleep 5
  done
  rm -f "$_pid_file" 2>/dev/null
}

case "$1" in
  apply)         cmd_apply ;;
  get-config)    cmd_get_config ;;
  reset-default) cmd_reset_default ;;
  list-apps)     cmd_list_apps ;;
  env-info)      cmd_env_info ;;
  watch-iso)     cmd_watch_iso ;;
  reload-ko)     sh "$MODDIR/service.sh" --reload ;;
  *)
    echo "usage: sync.sh <apply|get-config|reset-default|list-apps|env-info|watch-iso|reload-ko>"
    exit 2
    ;;
esac
