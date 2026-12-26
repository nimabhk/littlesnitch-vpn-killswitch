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

## Project Layout

```text
.
├── scripts/
│   ├── ls-vpn-profile-sync.sh        # 3s zero-packet kernel-route VPN watchdog
│   ├── ls-rule-patcher.py            # Idempotent Little Snitch 6.5 JSON rule patcher CLI
│   └── test-9router-isolation.sh     # Loopback health + direct target `node` WAN probe
├── rules/
│   ├── managed-rules.template.json   # Portable rule template (dynamic profile IDs & UID)
│   └── README.md                     # Managed rule sets, 35 domains & sanctioned-region notice
├── system/
│   ├── com.example.ls-vpn-profile-sync.plist.example  # LaunchAgent template
│   └── littlesnitch-profile.sudoers.example           # Least-privilege sudoers template
├── integrations/
│   └── hermes-vpn-fail-fast/         # Optional Hermes pre_llm_call guard plugin
├── tests/
│   ├── test_detect_vpn.py            # Mocked kernel-route unit tests for detect_vpn()
│   └── test_rule_patcher.py          # Unit tests for rule patcher & Hermes fail-fast hook
└── docs/
    ├── architecture.md               # Design, precedence rules, pitfalls & irdirect notes
    ├── installation.md               # Step-by-step setup, maintenance & rollback guide
    └── assets/
        └── sanctioned-regions-banner.svg
```

> [!NOTE]
> Personal exports, host backups, logs, and host-specific snapshots belong in `local-personal/` (or `backups/`), which are strictly ignored by `.gitignore` and never committed to Git.

## Quick Commands

Check VPN detection without changing Little Snitch (read-only):

```bash
./scripts/ls-vpn-profile-sync.sh --dry-run
./scripts/ls-vpn-profile-sync.sh --status
```

Run a single profile enforcement pass:

```bash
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

Copyright (c) 2026 Nima Behkar (https://nimabehkar.ir)

Licensed under the **Non-Commercial & Academic Research License** — free for personal use, internal testing/evaluation, and non-commercial academic or scientific research by accredited/reputable institutions. Commercial use requires a separate written commercial license.

- See [LICENSE](LICENSE) for full terms.
- Commercial licensing / contact: https://nimabehkar.ir
