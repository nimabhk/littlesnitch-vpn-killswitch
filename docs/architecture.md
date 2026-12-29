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

### Detection Algorithm (Shared Logic Across Both Watchdog Engines)

Both engines use **zero network packets** and evaluate IPv4-bearing `utun*` interfaces (ignoring macOS link-local IPv6-only `utun0`–`utun3`):

1. **Full-tunnel (`default-route`):** `default` (`0.0.0.0/0`) resolves to an IPv4-bearing `utun*`.
2. **Split-default (`split-default`):** both `0/1` and `128.0/1` resolve to IPv4-bearing `utun*` (WireGuard / AmneziaWG / OpenVPN).
3. **Broad public multi-prefix (`multi-prefix-broad`):** AdGuard-style split routes contain at least one public non-host prefix (`1 <= prefix_len <= 16`) on `<128.0.0.0` and one on `>=128.0.0.0` assigned to IPv4-bearing `utun*`. Private/CGNAT/loopback/link-local/multicast ranges (`0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `224+/4`), host routes (`H`), interface-scoped routes (`RTF_IFSCOPE`), and reject/blackhole routes (`R`/`B`) are excluded. This makes detection **immune to single `/32` host bypass routes** (such as a legacy `route add -host 1.1.1.1`).
4. **LPM fallback (`multi-prefix-lpm` / `1d`):** longest-prefix match (C) or `route -n get` (Bash) for both `1.1.1.1` and `128.0.0.1` resolving to IPv4-bearing `utun*`.
5. **System VPN fallback (`sc-vpn`):** `SCNetworkConnectionGetStatus` (Native C) or `scutil --nc list` (Bash).

### Option A: Native C Hybrid Engine (`native/ls-vpn-profile-sync`, Recommended)

- **Zero-fork kernel reads:** uses `getifaddrs()` + `sysctl(CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0)` (`~0.26 ms` average per check) and invokes `SystemConfiguration.framework` only when the routing check returns `OFF`.
- **Event-driven (`PF_ROUTE` + `kqueue`):** listens directly to `RTM_ADD`, `RTM_DELETE`, `RTM_CHANGE`, `RTM_REDIRECT`, `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_IFINFO`, and `RTM_IFINFO2` with a slow repeating heartbeat (`LS_HEARTBEAT_INTERVAL=30s`) strictly to counter manual profile switches or Little Snitch daemon restarts. Degrades gracefully to heartbeat-only if `PF_ROUTE` cannot be opened.
- **Asymmetric fail-closed timing:** on any route event while `last_state == ON`, probes immediately with **`0 ms` debounce**; if `OFF`, cancels pending debounce and enforces `No VPN` right away (`trigger=route-event-fail-closed`). `OFF -> ON` route bursts use bounded debounce (`LS_DEBOUNCE_MS=100`, `LS_MAX_DEBOUNCE_MS=250`).
- **Outage resilience, pre-login LaunchDaemon & diagnostics:** executes `sudo -n littlesnitch` (or invokes `littlesnitch` **directly without `sudo`** when running as `root`) via `posix_spawn()` capturing real `stderr` (rate-limited per state/error message). When enforcement fails (for example, while `at.obdev.littlesnitch.daemon` is still starting during boot), a fast one-shot retry timer (`LS_ERROR_RETRY_MS=500ms`) re-attempts without waiting for the `30s` heartbeat. Setting `LS_FAIL_CLOSED_ON_SIGTERM=1` forces `No VPN` before exiting on `SIGTERM`, ensuring clean reboots always start fail-closed. Running as a root **`LaunchDaemon`** (`system/com.example.ls-vpn-profile-sync-daemon.plist.example`) eliminates the pre-login boot leak window between Little Snitch daemon startup and user login. When VPN is `OFF` and Little Snitch fails, `current_profile` is **still atomically updated to `No VPN`** (with explicit `0644` permissions so UID-level hooks remain readable) so companion hooks (`hermes-vpn-fail-fast`) fail closed; when VPN is `ON` and enforcement fails, `current_profile` is never promoted to `VPN Connected`.

### Option B: Pure Bash Engine (`scripts/ls-vpn-profile-sync.sh`)

- Zero-compile fallback polling every `LS_POLL_INTERVAL` seconds (default `3s`).
- Calls `sudo -n littlesnitch -u <uid> profile -a "<profile>"` on every poll cycle (an in-memory IPC no-op with zero disk writes when already active) and rate-limits repeated errors.
- Because the watchdog is **level-triggered**, pause the LaunchAgent before making manual rule edits in `No Profile`.

### AmneziaWG `Reconnecting...` Behavior (Expected Kernel Blackhole)

When AmneziaWG enters `Reconnecting...` after a tunnel drop, `amneziawg-go` typically **keeps `utun*` up with `0/1` and `128.0/1` routes** until it recovers or the user disconnects. Those routes act as a **kernel blackhole** (outbound IPv4 traffic is dropped inside the dead tunnel rather than leaking over `en1`), which is why Little Snitch legitimately stays on `VPN Connected` and shows `0 bytes` incoming while regular browsers fail to load. The moment `utun*` or its `0/1` + `128.0/1` routes are torn down, the watchdog switches to `No VPN`.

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
- **AmneziaVPN `MacosRouteMonitor` boot self-routing loop:** When `AmneziaVPN-service` starts at boot before Wi-Fi associates, it can miss injecting the `/32` host bypass route for the VPN server endpoint. Connecting `amneziawg-go` then pushes `0/1` and `128.0/1` onto `utun*`, causing `amneziawg-go`'s own encrypted UDP packets to loop back into `utun*` at 60–80 MB/s with zero connectivity until Wi-Fi is toggled or the `/32` endpoint route is added via the physical default gateway.
- **Future-dated Little Snitch `TrafficLog` file corruption:** A past system clock jump forward leaves a future-dated file under `/Library/Application Support/Objective Development/Little Snitch/TrafficLog/`, triggering continuous `Time is jumping back` daemon log spam and empty `littlesnitch log-traffic` output until that file is moved or removed.

## 6. Optional Hermes `vpn-fail-fast` Hook

`integrations/hermes-vpn-fail-fast/` reads `~/.local/state/ls-vpn-sync/current_profile` in `<1ms` during `pre_llm_call` and immediately blocks online model requests while `No VPN` is active, letting configured offline/local models continue normally.
