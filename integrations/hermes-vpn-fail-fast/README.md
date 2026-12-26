# Hermes `vpn-fail-fast` Integration

Optional `pre_llm_call` hook plugin that reads the active Little Snitch profile written by `scripts/ls-vpn-profile-sync.sh` in `<1ms` and blocks online LLM calls immediately when `No VPN` is active, while letting offline/local models run without interruption.

## Installation

1. Copy this directory into your Hermes plugins folder as `vpn-fail-fast`:
   ```bash
   cp -R integrations/hermes-vpn-fail-fast ~/.hermes/plugins/vpn-fail-fast
   ```
2. Add `vpn-fail-fast` to `plugins.enabled` in `~/.hermes/config.yaml`.

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `LS_VPN_STATE_FILE` | `~/.local/state/ls-vpn-sync/current_profile` | Path to the active profile state file |
| `LS_PROFILE_OFF` | `No VPN` | Profile name that triggers fail-fast blocking |
| `LS_VPN_OFFLINE_MODELS` | *(empty)* | Comma-separated exact offline model names to always allow |
| `LS_VPN_OFFLINE_PREFIXES` | *(empty)* | Additional comma-separated offline model prefixes to always allow |
| `LS_VPN_FAIL_FAST_LANG` | `en` | Built-in message language (`en` or `fa`) |
| `LS_VPN_BLOCK_MESSAGE` | *(unset)* | Custom block message template supporting `{model}` |

## Built-In Offline Allowlist

- Exact match: `offline-local`
- Prefixes: `local/`, `local-`, `selfhosted/`, `selfhosted-`, `ollama/`, `lmstudio/`, `mlx/`, `sdwebui/`, `local-device/`
