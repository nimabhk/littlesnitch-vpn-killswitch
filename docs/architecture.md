# Architecture & Engineering Reference

This document consolidates the verified engineering details, rule-precedence model, and Little Snitch 6.5 pitfalls behind `littlesnitch-vpn-killswitch`.

![CRITICAL NOTICE — SANCTIONED & GEO-RESTRICTED REGIONS (E.G., IRAN)](assets/sanctioned-regions-banner.svg)

> [!CAUTION]
> **Why This Firewall Must Be Dynamic (Sanctioned & Geo-Restricted Regions):**
>
> For users in sanctioned countries (such as Iran), putting geo-restricted websites, AI platforms, cloud APIs, and desktop apps on a strict `No VPN` blocklist is **not merely convenient — it is strictly ESSENTIAL**.
>
> Static rules force an unsafe tradeoff between broken connectivity and accidental exposure. **Dynamic profile switching resolves that tradeoff**: apps and domains run normally only while the kernel routing table confirms an active VPN exit tunnel, and **fail closed immediately** on VPN drops to prevent **account bans, region lockouts, lost sessions, and broken service access**.

## 1. Dual-Architecture With `irdirect`

Most users in sanctioned regions need both protections simultaneously:

| Traffic Class | Tool | Mechanism |
| :--- | :--- | :--- |
| International / sanctioned services | **`littlesnitch-vpn-killswitch`** (this repo) | Dynamic Little Snitch 6.5 profiles (`VPN Connected` / `No VPN`) driven by real kernel exit routing |
| Domestic `.ir` banks, portals & APIs | **[`irdirect`](https://github.com/nimabhk/irdirect)** | Per-socket Darwin `IP_BOUND_IF` binding to the physical ISP interface without disabling the VPN |

**Compatibility note:** Modern [`irdirect`](https://github.com/nimabhk/irdirect) binds sockets directly via `IP_BOUND_IF` and does **not** alter system routing tables. Legacy pre-`IP_BOUND_IF` installs injected global `route add -host` entries that override split-VPN routes and can confuse exit-route checks or trigger unexpected `No VPN` transitions.

## 2. Why a Custom Profile Watchdog Exists

Little Snitch 6.5 Automatic Profile Switching (`APS` / `Known Networks`) only detects macOS `scutil --nc` VPN services and standard OpenVPN/WireGuard services. Userspace root-daemon tunnels such as **AdGuard VPN** and **AmneziaVPN-service** manage raw `utun*` interfaces and routing tables directly without registering in `scutil --nc`.

Keep native `Known Networks` Wi-Fi entries set to **Do Nothing**, and disable APS (`automaticProfileSwitchingEnabled = 0`) so macOS stops showing recurring Location Services prompts after reboots while Little Snitch profiles remain fully functional.

> [!TIP]
> If the Little Snitch 6 GUI crashes with `EXC_BREAKPOINT` (Swift Combine) when toggling APS off, disable it via CLI instead:
> ```bash
> sudo /Applications/Little\ Snitch.app/Contents/Components/littlesnitch write-preference automaticProfileSwitchingEnabled 0
> ```

## 3. Three-Profile Model & Zero-Packet Detection

| Profile | Role |
| :--- | :--- |
| `VPN Connected` | Active when an IPv4 `utun*` tunnel carries verified exit traffic (or `scutil --nc` reports `* (Connected)`). |
| `No VPN` | Active when no verified exit VPN tunnel is detected. |
| `No Profile` *(omitted `profile` key)* | Global rules evaluated in **every** profile. |

### Detection Algorithm (`scripts/ls-vpn-profile-sync.sh`)

Every `LS_POLL_INTERVAL` seconds (default `3s`), using **zero network packets**:

1. Collect `utun*` interfaces carrying an IPv4 `inet` address (ignores macOS link-local IPv6-only `utun0`–`utun3`).
2. Mark VPN **ON** if any of the following hold on those `utun*` interfaces:
   - Full-tunnel: `route -n get default` resolves to an IPv4-bearing `utun*`.
   - Split-default: both `0/1` and `128.0/1` in `netstat -rn -f inet` resolve to IPv4-bearing `utun*` (WireGuard / AmneziaWG / OpenVPN).
   - Multi-prefix split (AdGuard VPN style): both `route -n get 1.1.1.1` and `route -n get 128.0.0.1` resolve to IPv4-bearing `utun*`.
3. Fallback: `scutil --nc list` matches `^\*[[:space:]]+\(Connected\)`.
4. Enforce via `sudo -n littlesnitch -u <uid> profile -a "<profile>"` (an idempotent in-memory IPC no-op with zero disk writes when already active) and atomically update `current_profile` on state change.

Because the watchdog is **level-triggered**, any manual profile switch (including `No Profile`) is reverted within `<= 3s`. Pause the LaunchAgent before doing manual rule edits in `No Profile`. Repeated `sudo -n` failures are rate-limited to one log line per state transition to avoid log spam.

## 4. Rule Precedence & Canonical 3-Rule VPN-Only Pattern

Little Snitch 6.5 evaluates rules in strict order:

1. **Priority**: `high` > `normal` *(omitted)* > `low`
2. **Process specificity**: specific process (+ `via`) > any process *(omitted)*
3. **Remote specificity**: host/IP > domain (`remote-domains`) > `any`
4. **Action**: `deny` > `allow`

### Why Naive `No Profile: Deny (high)` Fails

Because `No Profile` applies in **all** profiles, `No Profile: deny (high)` collides with `VPN Connected: allow (high)` at equal priority and specificity — and **`deny` beats `allow`**, blocking traffic even when the VPN is connected.

### The Canonical 3-Rule Pattern

For any app or domain list that must work **only** under `VPN Connected`:

1. `No Profile` | `deny` | `priority: normal` *(omitted)*
2. `VPN Connected` | `allow` | `priority: high`
3. `No VPN` | `deny` | `priority: high`
4. **Scope existing `No Profile` `allow` rules** matching the same process or domains/subdomains to `VPN Connected` (excluding `127.0.0.1`, `::1`, `localhost`, and `local-net`), so higher-specificity allow rules cannot bypass `No Profile: deny (normal)`.

`scripts/ls-rule-patcher.py` automates all four steps idempotently using `"notes"` tags and omits `"direction"` to match Little Snitch 6.5's native outgoing rule schema.

## 5. Verified Little Snitch 6.5 Pitfalls

- **`restore-model -t` is NOT a dry-run flag:**
  - `-l` (`--list-users`) parses the model file without modifying the live configuration.
  - `-t` (`--preserve-terminal-access`) **applies the restore immediately** while preserving Terminal access. Always run `-l` first.
- **`identifier.ADHOC` ignores Homebrew `node`:** Selecting `/opt/homebrew/bin/node` via GUI `Choose...` binds rules to an ad-hoc cdhash (`useCount: 0`). Always target `path.opt/homebrew/Cellar/node/*/bin/node` (also survives `brew upgrade node`).
- **`Terminal.app via node *` bypass:** A dual-field rule (`process: identifier.APPLE/com.apple.Terminal`, `via: path.opt/homebrew/Cellar/node/*/bin/node`) is more specific than bare `node *` and bypasses bare `node *` denies when `node` is launched from Terminal. Mirror all four isolation rules onto `Terminal.app via node *`.
- **Non-exit `utun*` false positives:** Never detect VPN purely from IPv4 presence on `utun*` (Tailscale without exit node or DNS-only WARP would look "ON" with traffic still exiting your ISP).
- **HTTP 451 & circuit-breaker test traps:** Never treat `r.jina.ai` `HTTP 451` as firewall blocking — it proves traffic **left the host**. And consecutive probes through a gateway like 9Router trip its 30s per-provider circuit breaker. Use `scripts/test-9router-isolation.sh`, which probes directly from the resolved `node` binary with proxy env vars bypassed for loopback checks.
- **No read-only `profile` status CLI:** Little Snitch 6.5 CLI has no flag to print the active profile; `ls-vpn-profile-sync.sh` persists the last successfully enforced profile atomically in `~/.local/state/ls-vpn-sync/current_profile`.

## 6. Optional Hermes `vpn-fail-fast` Hook

`integrations/hermes-vpn-fail-fast/` reads `~/.local/state/ls-vpn-sync/current_profile` in `<1ms` during `pre_llm_call` and immediately blocks online model requests while `No VPN` is active, letting configured offline/local models continue normally.
