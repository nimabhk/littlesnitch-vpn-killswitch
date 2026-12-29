# Little Snitch VPN Kill Switch

A dynamic macOS **Little Snitch 6.5+** firewall watchdog, idempotent rule patcher, and isolation verifier for raw `utun*` VPN clients (**AdGuard VPN**, **AmneziaVPN / AmneziaWG**, **WireGuard**, and macOS `scutil --nc` VPNs).

![CRITICAL NOTICE — SANCTIONED & GEO-RESTRICTED REGIONS (E.G., IRAN)](docs/assets/sanctioned-regions-banner.svg)

> [!CAUTION]
> **CRITICAL FOR USERS IN SANCTIONED & GEO-RESTRICTED COUNTRIES (E.G., IRAN):**
>
> **Putting sanctioned websites, AI platforms, cloud APIs, and desktop apps on the `No VPN` blocklist is NOT merely useful — it is strictly ESSENTIAL.**
>
> **This is the primary reason this firewall is dynamic.** A single background reconnect, silent token refresh, CLI call, or auto-reloaded browser tab leaking over a domestic IP during a brief VPN drop can trigger **permanent account suspension/bans, sudden region lockouts, corrupted sessions, and broken service access**. By switching Little Snitch profiles dynamically based on real kernel exit routing, these services work seamlessly while the VPN tunnel is verified active and **fail closed immediately** the moment the VPN disconnects.

## Complementary Tool: `irdirect` (Direct Domestic Access Without Dropping VPN)

When living behind sanctions, you face two opposite routing needs at the same time:

1. **International / sanctioned services must stay VPN-locked** — handled by **this repository** (`littlesnitch-vpn-killswitch`).
2. **Domestic Iranian services (`.ir` banks, government portals, local APIs) often require a direct domestic ISP IP** — handled by **[`irdirect`](https://github.com/nimabhk/irdirect)** (`https://github.com/nimabhk/irdirect`).

`irdirect` binds only the requested command, script, or isolated browser profile to your physical interface via Darwin kernel socket binding (`IP_BOUND_IF`), so you **never** have to disconnect your VPN or disable this kill-switch to use domestic services.

> [!WARNING]
> **Legacy `irdirect` Route Warning:** Use modern [`irdirect`](https://github.com/nimabhk/irdirect) (`IP_BOUND_IF` socket binding). Legacy installs injected global `route add -host` entries that override split-VPN routes and can interfere with VPN-state detection.

## Two Watchdog Engines (Choose One)

This repository provides two interchangeable watchdog implementations that share the same Little Snitch profile model, state file (`~/.local/state/ls-vpn-sync/current_profile`), and least-privilege `sudoers` rule:

| Feature | Option A: Native C Hybrid (`native/`) — **Recommended** | Option B: Pure Bash (`scripts/ls-vpn-profile-sync.sh`) |
| :--- | :--- | :--- |
| Trigger model | Real-time `PF_ROUTE` + `kqueue` events + `30s` heartbeat | Fixed `3s` polling loop (`LS_POLL_INTERVAL`) |
| Detection latency | `~0.26 ms` in-process, **zero fork**, `0 ms` instant fail-closed on `ON → OFF` | `~40–50 ms` per cycle (`0–3s` reaction window) |
| Idle overhead | `~0%` CPU, `~1.66 MB` phys footprint, `sudo` only on transition/heartbeat | `~1,200` cycles/hr, `sudo` + 5–20 subprocess forks every cycle |
| `/32` host-route immunity | Broad public prefix check (`multi-prefix-broad`) + LPM fallback | Broad public prefix check + single-IP fallback |
| Little Snitch outage behavior | Captures real `stderr` + **fail-closed `No VPN` state file** | Generic suppressed error + state file stays stale |
| Setup requirement | Compile once with `clang` (`make -C native all`) | Zero-compile (`bash`) |

## Project Layout

```text
.
├── native/                           # Option A: Native C hybrid PF_ROUTE + kqueue watchdog (recommended)
│   ├── ls_vpn_detect.c / .h          # Zero-fork getifaddrs + NET_RT_DUMP + SC fallback
│   ├── ls_vpn_sync.c                 # Event-driven daemon, asymmetric fail-closed, posix_spawn
│   ├── Makefile                      # Builds ls-vpn-profile-sync & test binaries
│   ├── test_detect.c                 # C unit tests + live microbenchmark
│   └── test_e2e.py                   # E2E CLI & daemon tests (mock sudo + SIGUSR1 test hook)
├── scripts/
│   ├── ls-vpn-profile-sync.sh        # Option B: Zero-compile 3s bash kernel-route watchdog
│   ├── ls-rule-patcher.py            # Idempotent Little Snitch 6.5 JSON rule patcher CLI
│   └── test-9router-isolation.sh     # Loopback health + direct target `node` WAN probe
├── rules/
│   ├── managed-rules.template.json   # Portable rule template (dynamic profile IDs & UID)
│   └── README.md                     # Managed rule sets, 52 domains & sanctioned-region notice
├── system/
│   ├── com.example.ls-vpn-profile-sync-daemon.plist.example  # Root LaunchDaemon template (pre-login fail-closed)
│   ├── com.example.ls-vpn-profile-sync-native.plist.example  # Native C LaunchAgent template
│   ├── com.example.ls-vpn-profile-sync.plist.example         # Bash LaunchAgent template
│   └── littlesnitch-profile.sudoers.example                  # Least-privilege sudoers template
├── integrations/
│   └── hermes-vpn-fail-fast/         # Optional Hermes pre_llm_call guard plugin
├── tests/
│   ├── test_detect_vpn.py            # Mocked kernel-route unit tests for bash detect_vpn()
│   └── test_rule_patcher.py          # Unit tests for rule patcher & Hermes fail-fast hook
└── docs/
    ├── architecture.md               # Design, precedence rules, pitfalls & irdirect notes
    ├── installation.md               # Step-by-step setup (Native C & Bash), migration & rollback
    └── assets/
        └── sanctioned-regions-banner.svg
```

> [!NOTE]
> Personal exports, host backups, logs, and host-specific snapshots belong in `local-personal/` (or `backups/`), which are strictly ignored by `.gitignore` and never committed to Git.

## Quick Commands

Build and test the **Native C** watchdog (recommended):

```bash
make -C native all test-bins test
./native/ls-vpn-profile-sync --dry-run
./native/ls-vpn-profile-sync --status
```

Check **Bash** watchdog detection without changing Little Snitch (read-only):

```bash
./scripts/ls-vpn-profile-sync.sh --dry-run
./scripts/ls-vpn-profile-sync.sh --status
```

Run a single profile enforcement pass:

```bash
./native/ls-vpn-profile-sync --once
# Or Bash:
./scripts/ls-vpn-profile-sync.sh --once
```

Patch an exported Little Snitch model idempotently (dry-run or write output):

```bash
python3 scripts/ls-rule-patcher.py --input local-personal/backups/export.json --dry-run
python3 scripts/ls-rule-patcher.py \
  --input local-personal/backups/export.json \
  --output local-personal/backups/patched.json \
  --extra-domain example.com
```

Verify outbound `node` isolation (works with or without local AI gateways):

```bash
./scripts/test-9router-isolation.sh --skip-local-ai --expect-vpn off
./scripts/test-9router-isolation.sh --expect-vpn on
```

Run automated unit tests (no root, no live network/firewall mutation):

```bash
python3 -m unittest discover -s tests -v
```

> [!IMPORTANT]
> **Critical Little Snitch 6.5 CLI Flag Warning (`-l` vs. `-t`):**
> - Use `restore-model -l <file.json>` (`--list-users`) for a **non-destructive parse check**.
> - `restore-model -t <file.json>` (`--preserve-terminal-access`) **APPLIES the restore immediately** while keeping Terminal access enabled. It is **not** a dry-run flag.

## Documentation

- [Installation & Setup Guide](docs/installation.md)
- [Architecture & Pitfalls Reference](docs/architecture.md)
- [Managed Rules & Domain List](rules/README.md)
- [Optional Hermes `vpn-fail-fast` Plugin](integrations/hermes-vpn-fail-fast/README.md)
- Companion tool: [`irdirect` on GitHub](https://github.com/nimabhk/irdirect)

## License

Required Notice: Copyright (c) 2026 Nima Behkar (https://nimabehkar.ir)

Licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`). Free for noncommercial use. Commercial use requires a separate written commercial license via [nimabehkar.ir](https://nimabehkar.ir).
