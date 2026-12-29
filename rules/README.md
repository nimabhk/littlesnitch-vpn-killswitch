# Managed Rule Templates

`rules/managed-rules.template.json` defines portable, declarative Little Snitch 6.5+ rule sets using symbolic profile names (`"VPN Connected"` / `"No VPN"`) and no hardcoded profile IDs or numeric UIDs. Apply it cleanly with `scripts/ls-rule-patcher.py`.

![CRITICAL NOTICE — SANCTIONED & GEO-RESTRICTED REGIONS (E.G., IRAN)](../docs/assets/sanctioned-regions-banner.svg)

> [!CAUTION]
> **MANDATORY CONTEXT FOR SANCTIONED & GEO-RESTRICTED REGIONS (E.G., IRAN):**
>
> **Blocking these domains and apps under `No VPN` is NOT merely a best practice — it is strictly ESSENTIAL.**
>
> Every background telemetry ping, token refresh, or auto-reloaded tab sent over a domestic IP when a VPN disconnects can lead to **account bans, permanent region lockouts, flagged billing/API keys, and broken service access**. The entire purpose of making this Little Snitch setup dynamic is to keep sanctioned services reachable when the VPN tunnel is verified active and **hard-blocked the instant the VPN drops**.

## Included Rule Sets

| Tag | Category | Optional? | Summary |
| :--- | :--- | :---: | :--- |
| `ai-services-vpn-only` | `sanctioned-services` | No | System-wide (`Any Process`) canonical 3-rule VPN-only lock across 52 AI, developer, payment & cloud domains |
| `google-auth-vpn-only` | `google-auth` | Yes | Standalone canonical 3-rule VPN-only lock for `accounts.google.com` and `oauth2.googleapis.com` (kept separate so it can be toggled off easily in Little Snitch GUI if emergency non-VPN Google auth is needed) |
| `gemini-app-vpn-killswitch` | `app-killswitch` | No | Canonical 3-rule VPN-only lock for `com.google.GeminiMacOS` and its launcher |
| `antigravity-vpn-killswitch` | `app-killswitch` | Yes | Canonical 3-rule VPN-only lock for all three code-signed Antigravity binaries (`com.google.antigravity`, `com.google.antigravity.helper`, `language_server`) |
| `9router-isolation-rule` | `node-runtime-isolation` | Yes | Homebrew `node *` kill-switch (`path.opt/homebrew/Cellar/node/*/bin/node`) keeping `127.0.0.1` and `local-net` open |
| `9router-isolation-terminal-rule` | `node-runtime-isolation` | Yes | Mirrors `9router-isolation-rule` on `Terminal.app via node *` to close the `via` specificity bypass |

## `ai-services-vpn-only` Domain List (52 Domains)

Little Snitch `remote-domains` entries match the domain and all of its subdomains:

- **Google AI / Gemini / Antigravity / NotebookLM**: `ai.google.dev`, `aistudio.google.com`, `alkalimakersuite-pa.clients6.google.com`, `antigravity.google`, `bard.google.com`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `deepmind.com`, `deepmind.google`, `gemini.google.com`, `generativelanguage.googleapis.com`, `labs.google`, `makersuite.google.com`, `notebooklm.google`, `notebooklm.google.com`, `proactivebackend-pa.googleapis.com` *(general `google.com` stays unblocked)*
- **OpenAI / ChatGPT / Sora**: `chatgpt.com`, `oaistatic.com`, `oaiusercontent.com`, `openai.com`, `sora.com`
- **Anthropic / Claude**: `anthropic.com`, `clau.de`, `claude.ai`, `claude.com`, `claudeusercontent.com`
- **Meta AI / Llama**: `llama.com`, `meta.ai`, `meta.com`
- **xAI / Grok / Groq**: `grok.com`, `groq.com`, `x.ai`
- **NVIDIA**: `nvidia.cn`, `nvidia.com`, `nvidiagrid.net`
- **Developer, AI & Cloud Platforms**: `canva.com`, `cursor.com`, `cursor.sh`, `deepseek.com`, `githubcopilot.com`, `hf.co`, `huggingface.co`, `muse.ai`, `opencode.ai`, `openrouter.ai`, `supabase.co`, `vercel.app`, `vercel.com`, `vercel.sh`
- **Payments**: `airwallex.com`, `paypal.com`, `stripe.com`

## Adding Custom Domains & Selective Tagging

Add extra domains without editing the template file:

```bash
python3 scripts/ls-rule-patcher.py \
  --input local-personal/backups/export.json \
  --output local-personal/backups/patched.json \
  --extra-domain example.com \
  --extra-domain api.example.org
```

Apply only the core rule sets (skipping optional Homebrew `node *` isolation rules):

```bash
python3 scripts/ls-rule-patcher.py \
  --input local-personal/backups/export.json \
  --output local-personal/backups/patched.json \
  --tags ai-services-vpn-only,gemini-app-vpn-killswitch
```

## How Auto-Scoping Prevents Bypasses

Any pre-existing `No Profile` `allow` rule matching a managed VPN-only process or any managed domain (or subdomain) is automatically scoped to `"VPN Connected"` so it cannot bypass `No Profile: deny (normal)`. Loopback and LAN exemptions (`127.0.0.1`, `::1`, `localhost`, `local-net`) are always preserved. Pass `--no-scope-existing` only if you intentionally want to manage conflicts by hand.

## Accessing Domestic Services While VPN Is Active

For Iranian domestic sites (`.ir`, banks, government portals, local APIs) that refuse VPN exit IPs, do **not** disable this firewall or disconnect your VPN — use **[`irdirect`](https://github.com/nimabhk/irdirect)** for kernel-scoped (`IP_BOUND_IF`) direct ISP routing.

When running `irdirect` via `SwiftBar` + `Firefox Direct`, keep a `Priority: High` `Deny` rule in `All Profiles` covering the same 52 sanctioned domains on both `SwiftBar via Homebrew Python 3.14` and `/Applications/Firefox Direct.app/Contents/MacOS/firefox-bin` (with a `Priority: Regular` `Allow any` rule underneath) so sanctioned traffic can never exit over the direct domestic interface.
