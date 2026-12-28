#!/usr/bin/env bash
set -uo pipefail

# Lightweight, zero-packet VPN tunnel watchdog for Little Snitch 6.5+.
# Detects active exit routing on IPv4-bearing utun* interfaces (default route,
# 0/1 + 128.0/1 split-default pair, or AdGuard-style multi-prefix routing to
# 1.1.1.1 & 128.0.0.1) so non-exit tunnels (e.g., Tailscale without exit node or
# DNS-only WARP) do NOT trigger false positives. Falls back to `scutil --nc list`.
#
# Compatibility note (irdirect):
# Designed to coexist cleanly with modern `irdirect` (https://github.com/nimabhk/irdirect),
# which binds domestic traffic per-socket via Darwin `IP_BOUND_IF` instead of injecting
# global `route add -host` entries that override split-VPN routes.
#
# Atomically writes the active profile name to `$STATE_FILE` on change so companion
# tools (such as the optional Hermes `vpn-fail-fast` hook) can fail fast in <1ms.

# Append system sbin directories so launchd always locates ifconfig/route/netstat/scutil
# while allowing tests to prepend mock binaries to PATH.
export PATH="${PATH}:/usr/sbin:/sbin"

LS_BIN="${LS_BIN:-/Applications/Little Snitch.app/Contents/Components/littlesnitch}"
TARGET_UID="${LS_TARGET_UID:-$(id -u)}"
POLL_INTERVAL="${LS_POLL_INTERVAL:-3}"
PROFILE_ON="${LS_PROFILE_ON:-VPN Connected}"
PROFILE_OFF="${LS_PROFILE_OFF:-No VPN}"
LOG_DIR="${LS_STATE_DIR:-$HOME/.local/state/ls-vpn-sync}"
STATE_FILE="${LS_VPN_STATE_FILE:-$LOG_DIR/current_profile}"

CURRENT_TMP=""

cleanup_tmp() {
  if [[ -n "$CURRENT_TMP" && -e "$CURRENT_TMP" ]]; then
    rm -f "$CURRENT_TMP"
  fi
  CURRENT_TMP=""
}
on_signal() {
  cleanup_tmp
  exit 0
}
trap cleanup_tmp EXIT
trap on_signal INT TERM

usage() {
  cat <<'EOF'
Usage: ls-vpn-profile-sync.sh [OPTION]

Monitors macOS kernel routing tables and enforces the matching Little Snitch
profile ("VPN Connected" or "No VPN") every LS_POLL_INTERVAL seconds.

Options:
  --dry-run   Detect VPN state and print the profile that would be enforced (read-only).
  --once      Run a single detection and enforcement pass, then exit.
  --status    Print detected VPN state and cached state file value (read-only).
  -h, --help  Show this help message and exit.

Environment overrides:
  LS_BIN             Path to the `littlesnitch` CLI binary
  LS_TARGET_UID      Target macOS numeric UID (default: $(id -u))
  LS_POLL_INTERVAL   Poll interval in seconds (default: 3)
  LS_PROFILE_ON      Profile name when VPN is active (default: "VPN Connected")
  LS_PROFILE_OFF     Profile name when VPN is inactive (default: "No VPN")
  LS_STATE_DIR       State directory (default: ~/.local/state/ls-vpn-sync)
  LS_VPN_STATE_FILE  Cached active profile file (default: $LS_STATE_DIR/current_profile)
EOF
}

_has_iface() {
  local needle="$1"
  local list="$2"
  [[ -n "$needle" ]] && printf '%s\n' "$list" | grep -qx "$needle"
}

detect_vpn() {
  # 1) Collect utun* interfaces that carry an IPv4 address
  local utun_ifaces
  utun_ifaces="$(ifconfig -u 2>/dev/null | awk '/^utun[0-9]+:/{sub(":", "", $1); u=$1; next} /^[^ \t]/{u=""} u && $1=="inet"{print u}' | sort -u)"

  if [[ -n "$utun_ifaces" ]]; then
    # 1a) Standard full-tunnel default route on utun*
    local def_if
    def_if="$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')"
    if _has_iface "$def_if" "$utun_ifaces"; then
      echo "ON"
      return 0
    fi

    # 1b) WireGuard / AmneziaWG / OpenVPN split-default pair (0/1 + 128.0/1) on utun*
    local r0 r128
    r0="$(netstat -rn -f inet 2>/dev/null | awk '$1=="0/1"{print $4; exit}')"
    r128="$(netstat -rn -f inet 2>/dev/null | awk '$1=="128.0/1"{print $4; exit}')"
    if _has_iface "$r0" "$utun_ifaces" && _has_iface "$r128" "$utun_ifaces"; then
      echo "ON"
      return 0
    fi

    # 1c) AdGuard-style broad public non-host split prefixes on utun*
    # Immune to single /32 host bypass routes (e.g., 1.1.1.1/32 on en1).
    local lo_ok=0 hi_ok=0 dest flags iface
    while read -r dest flags iface; do
      _has_iface "$iface" "$utun_ifaces" || continue
      # Skip host routes (/32), interface-scoped routes, and reject/blackhole routes
      [[ "$flags" == *[HIRB]* ]] && continue
      local base="$dest" plen=""
      if [[ "$dest" == */* ]]; then
        base="${dest%%/*}"
        plen="${dest#*/}"
      fi
      local first="${base%%.*}"
      [[ "$first" =~ ^[0-9]+$ ]] || continue
      local second=0
      if [[ "$base" == *.* ]]; then
        local rest="${base#*.}"
        second="${rest%%.*}"
        [[ "$second" =~ ^[0-9]+$ ]] || second=0
      fi
      if [[ -z "$plen" ]]; then
        if (( first >= 1 && first <= 126 )) && [[ "$base" != *.* ]]; then
          plen=8
        elif (( first >= 128 && first <= 191 )) && [[ "$base" =~ ^[0-9]+\.[0-9]+$ ]]; then
          plen=16
        elif [[ "$base" == "192.168" ]]; then
          continue
        else
          plen=32
        fi
      fi
      [[ "$plen" =~ ^[0-9]+$ ]] || continue
      (( plen >= 1 && plen <= 16 )) || continue
      # Exclude private, CGNAT, loopback, link-local, 0/8, and multicast/reserved ranges
      if (( first == 0 && plen >= 8 )); then continue; fi
      if (( first == 10 || first == 127 || first >= 224 )); then continue; fi
      if (( first == 100 && second >= 64 && second <= 127 && plen >= 10 )); then continue; fi
      if (( first == 169 && second == 254 && plen == 16 )); then continue; fi
      if (( first == 172 && second >= 16 && second <= 31 && plen >= 12 )); then continue; fi
      if (( first == 192 && second == 168 && plen == 16 )); then continue; fi
      if (( first < 128 )); then
        lo_ok=1
      else
        hi_ok=1
      fi
      if (( lo_ok == 1 && hi_ok == 1 )); then
        echo "ON"
        return 0
      fi
    done < <(netstat -rn -f inet 2>/dev/null | awk 'NR>4 && $4 ~ /^utun[0-9]+$/ {print $1, $3, $4}')

    # 1d) Fallback single-IP route lookup (0 packets sent)
    local ip1_if ip2_if
    ip1_if="$(route -n get 1.1.1.1 2>/dev/null | awk '/interface:/{print $2; exit}')"
    ip2_if="$(route -n get 128.0.0.1 2>/dev/null | awk '/interface:/{print $2; exit}')"
    if _has_iface "$ip1_if" "$utun_ifaces" && _has_iface "$ip2_if" "$utun_ifaces"; then
      echo "ON"
      return 0
    fi
  fi

  # 2) Fallback: macOS system VPNs registered in scutil
  if scutil --nc list 2>/dev/null | grep -qE '^\*[[:space:]]+\(Connected\)'; then
    echo "ON"
    return 0
  fi

  echo "OFF"
}

write_state_file() {
  local profile="$1"
  local existing=""
  if [[ -f "$STATE_FILE" ]]; then
    existing="$(cat "$STATE_FILE" 2>/dev/null || true)"
  fi
  if [[ "$existing" != "$profile" ]]; then
    mkdir -p "$(dirname "$STATE_FILE")"
    CURRENT_TMP="${STATE_FILE}.tmp.$$"
    printf '%s\n' "$profile" > "$CURRENT_TMP" && mv -f "$CURRENT_TMP" "$STATE_FILE"
    CURRENT_TMP=""
  fi
}

apply_profile() {
  local state="$1"
  local log_change="${2:-1}"
  local log_error="${3:-1}"
  local profile="$PROFILE_OFF"
  if [[ "$state" == "ON" ]]; then
    profile="$PROFILE_ON"
  fi
  if sudo -n "$LS_BIN" -u "$TARGET_UID" profile -a "$profile" >/dev/null 2>&1; then
    write_state_file "$profile"
    if [[ "$log_change" == "1" ]]; then
      echo "$(date '+%Y-%m-%d %H:%M:%S') [sync] VPN=$state -> enforced '$profile'"
    fi
    return 0
  fi
  if [[ "$log_error" == "1" ]]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') [sync] ERROR activating '$profile' (check sudoers / Allow access via Terminal)" >&2
  fi
  return 1
}

case "${1:-}" in
  --dry-run)
    cur="$(detect_vpn)"
    if [[ "$cur" == "ON" ]]; then
      echo "VPN=ON (would enforce '$PROFILE_ON')"
    else
      echo "VPN=OFF (would enforce '$PROFILE_OFF')"
    fi
    exit 0
    ;;
  --once)
    cur="$(detect_vpn)"
    apply_profile "$cur" 1 1
    exit $?
    ;;
  --status)
    cur="$(detect_vpn)"
    cached="<none>"
    if [[ -f "$STATE_FILE" ]]; then
      cached="$(cat "$STATE_FILE" 2>/dev/null || echo "<unreadable>")"
      [[ -z "$cached" ]] && cached="<empty>"
    fi
    echo "detected_vpn=$cur"
    echo "cached_profile=$cached"
    echo "state_file=$STATE_FILE"
    exit 0
    ;;
  -h|--help)
    usage
    exit 0
    ;;
  "")
    ;;
  *)
    echo "Unknown option: $1" >&2
    usage >&2
    exit 2
    ;;
esac

last_state=""
last_error_state=""
while true; do
  cur="$(detect_vpn)"
  if [[ "$cur" != "$last_state" ]]; then
    log_err=1
    [[ "$cur" == "$last_error_state" ]] && log_err=0
    if apply_profile "$cur" 1 "$log_err"; then
      last_state="$cur"
      last_error_state=""
    else
      last_error_state="$cur"
    fi
  else
    # Enforce every poll cycle even if profile was changed manually (rate-limit errors)
    log_err=1
    [[ "$cur" == "$last_error_state" ]] && log_err=0
    if apply_profile "$cur" 0 "$log_err"; then
      last_error_state=""
    else
      last_error_state="$cur"
    fi
  fi
  sleep "$POLL_INTERVAL" &
  wait $! || true
done
