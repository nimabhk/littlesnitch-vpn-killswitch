# Installation & Operations Guide

## Prerequisites

- macOS with **Little Snitch 6.5+**
- Python 3.9+ (standard library only; no `pip` dependencies)
- In Little Snitch GUI:
  - Enable `Settings -> Security -> Allow access via Terminal`
  - Keep `Allow Global Rule Editing` **unchecked**
  - Create two profiles: **`VPN Connected`** and **`No VPN`**
  - Keep Wi-Fi entries in `Known Networks` set to **Do Nothing**
  - Disable `Automatic Profile Switching (APS)` to stop recurring Location Services prompts (if the UI crashes with `EXC_BREAKPOINT`, run: `sudo /Applications/Little\ Snitch.app/Contents/Components/littlesnitch write-preference automaticProfileSwitchingEnabled 0`)

## 1. Install the Watchdog (Choose One)

### Option A: Native C Hybrid Watchdog (Recommended)

Requires Xcode Command Line Tools (`clang`). Uses `PF_ROUTE` + `kqueue` for real-time route events, `~0.26 ms` zero-fork detection, instant `0 ms` fail-closed on `ON -> OFF`, and a `30s` heartbeat.

```bash
mkdir -p ~/scripts ~/.local/state/ls-vpn-sync
make -C native all
cp native/ls-vpn-profile-sync ~/scripts/ls-vpn-profile-sync
chmod 755 ~/scripts/ls-vpn-profile-sync
```

Verify detection in read-only mode:

```bash
~/scripts/ls-vpn-profile-sync --dry-run
```

### Option B: Pure Bash Watchdog (Zero-Compile Fallback)

Simple `3s` polling loop (`LS_POLL_INTERVAL=3`) with no compiler required.

```bash
mkdir -p ~/scripts ~/.local/state/ls-vpn-sync
cp scripts/ls-vpn-profile-sync.sh ~/scripts/ls-vpn-profile-sync.sh
chmod +x ~/scripts/ls-vpn-profile-sync.sh
```

Verify detection in read-only mode:

```bash
~/scripts/ls-vpn-profile-sync.sh --dry-run
```

## 2. Configure Least-Privilege `sudoers`

Copy `system/littlesnitch-profile.sudoers.example` as a guide and replace `__USER__` with `$(whoami)` and `__UID__` with `$(id -u)`:

```bash
sudo visudo -f /etc/sudoers.d/littlesnitch-profile
```

Verify permissions (`0440 root:wheel`) and syntax:

```bash
sudo chmod 0440 /etc/sudoers.d/littlesnitch-profile
sudo visudo -cf /etc/sudoers.d/littlesnitch-profile
```

Test a single enforcement pass:

```bash
# Option A (Native C):
~/scripts/ls-vpn-profile-sync --once
~/scripts/ls-vpn-profile-sync --status

# Option B (Bash):
~/scripts/ls-vpn-profile-sync.sh --once
~/scripts/ls-vpn-profile-sync.sh --status
```

## 3. Install the Watchdog Service (LaunchDaemon Recommended)

### Pre-Login Root LaunchDaemon (Recommended — Eliminates Boot Leak Window)

A user `LaunchAgent` only starts after login, leaving a gap after a reboot or crash while Little Snitch loads its last persisted profile (`VPN Connected`) before the VPN tunnel is up. Running the Native C binary as a root **`LaunchDaemon`** closes that gap: it runs pre-login alongside `at.obdev.littlesnitch.daemon`, calls `littlesnitch` directly without `sudo`, retries enforcement failures every `500 ms` (`LS_ERROR_RETRY_MS=500`), and enforces `No VPN` on shutdown (`LS_FAIL_CLOSED_ON_SIGTERM=1`).

```bash
sudo cp native/ls-vpn-profile-sync /usr/local/bin/ls-vpn-profile-sync
sudo chown root:wheel /usr/local/bin/ls-vpn-profile-sync
sudo chmod 755 /usr/local/bin/ls-vpn-profile-sync

sed -e "s|__HOME__|$HOME|g" -e "s|__TARGET_UID__|$(id -u)|g" \
  system/com.example.ls-vpn-profile-sync-daemon.plist.example \
  | sudo tee /Library/LaunchDaemons/com.example.ls-vpn-profile-sync.plist >/dev/null
sudo chown root:wheel /Library/LaunchDaemons/com.example.ls-vpn-profile-sync.plist
sudo chmod 644 /Library/LaunchDaemons/com.example.ls-vpn-profile-sync.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/com.example.ls-vpn-profile-sync.plist
```

### Option A: Native C LaunchAgent (User-Session Only)

```bash
sed "s|__HOME__|$HOME|g" system/com.example.ls-vpn-profile-sync-native.plist.example \
  > ~/Library/LaunchAgents/com.example.ls-vpn-profile-sync.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.example.ls-vpn-profile-sync.plist
```

### Option B: Bash LaunchAgent

```bash
sed "s|__HOME__|$HOME|g" system/com.example.ls-vpn-profile-sync.plist.example \
  > ~/Library/LaunchAgents/com.example.ls-vpn-profile-sync.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.example.ls-vpn-profile-sync.plist
```

### Migrating From Bash to Native C

1. Build and install `~/scripts/ls-vpn-profile-sync`, and confirm `--dry-run` and `--once` succeed first.
2. Back up your existing plist in `~/Library/LaunchAgents/`.
3. Replace the plist using `system/com.example.ls-vpn-profile-sync-native.plist.example` (keeping your custom `Label`).
4. Reload:
   ```bash
   launchctl bootout "gui/$(id -u)/com.example.ls-vpn-profile-sync"
   launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.example.ls-vpn-profile-sync.plist
   ```

Confirm it is running:

```bash
launchctl list | grep ls-vpn-profile-sync
tail -n 20 ~/.local/state/ls-vpn-sync/sync.log
```

## 4. Apply Managed Rules Safely

Keep all exports and patched outputs inside gitignored `local-personal/backups/`:

```bash
mkdir -p local-personal/backups
TS=$(date +%Y%m%d-%H%M%S)

# 1. Backup live model
sudo /Applications/Little\ Snitch.app/Contents/Components/littlesnitch export-model \
  > "local-personal/backups/littlesnitch-backup-$TS.json"

# 2. Patch idempotently (optionally limit with --tags or add --extra-domain)
python3 scripts/ls-rule-patcher.py \
  --input "local-personal/backups/littlesnitch-backup-$TS.json" \
  --output "local-personal/backups/littlesnitch-patched-$TS.json"

# 3. Parse-check ONLY (NON-DESTRUCTIVE)
sudo /Applications/Little\ Snitch.app/Contents/Components/littlesnitch restore-model -l \
  "local-personal/backups/littlesnitch-patched-$TS.json"

# 4. Apply live (APPLIES immediately while preserving Terminal access)
sudo /Applications/Little\ Snitch.app/Contents/Components/littlesnitch restore-model -t \
  "local-personal/backups/littlesnitch-patched-$TS.json"
```

> [!CAUTION]
> Never treat `restore-model -t` as a dry-run flag! On Little Snitch 6.5, `-t` (`--preserve-terminal-access`) **writes the model immediately**. Always run `-l` (`--list-users`) first to check parsing without changing live rules.

## 5. Verify Isolation

With VPN **ON**:

```bash
./scripts/test-9router-isolation.sh --expect-vpn on
# Or if you do not run local AI gateways:
./scripts/test-9router-isolation.sh --skip-local-ai --expect-vpn on
```

With VPN **OFF** (expect `BLOCKED` on WAN probe, `[OK]` on local services):

```bash
./scripts/test-9router-isolation.sh --expect-vpn off
```

## 6. Maintenance (Pause / Resume) & Rollback

Because the watchdog is level-triggered (`30s` heartbeat on Native C; `3s` poll on Bash), pause it before switching manually to `No Profile`:

```bash
# Pause
launchctl bootout "gui/$(id -u)/com.example.ls-vpn-profile-sync"

# Resume
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.example.ls-vpn-profile-sync.plist
```

To roll back rules immediately:

1. Quick temporary override: menu bar -> Little Snitch -> **Turn Off Network Filter**, or deactivate the `No VPN` deny rule.
2. Full rollback to backup:
   ```bash
   sudo /Applications/Little\ Snitch.app/Contents/Components/littlesnitch restore-model -t \
     "local-personal/backups/littlesnitch-backup-<TS>.json"
   ```

## 7. Optional: Domestic Direct Access (`irdirect`)

To access domestic Iranian sites (`.ir`, banks, local APIs) without disconnecting your VPN or pausing this firewall, install modern [`irdirect`](https://github.com/nimabhk/irdirect). It uses per-socket `IP_BOUND_IF` binding and leaves system routing tables untouched.
