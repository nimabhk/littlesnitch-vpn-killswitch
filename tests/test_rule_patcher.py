"""Unit tests for scripts/ls-rule-patcher.py and integrations/hermes-vpn-fail-fast."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PATCHER_PATH = REPO_ROOT / "scripts" / "ls-rule-patcher.py"
TEMPLATE_PATH = REPO_ROOT / "rules" / "managed-rules.template.json"
PLUGIN_PATH = REPO_ROOT / "integrations" / "hermes-vpn-fail-fast" / "__init__.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


patcher = _load_module("ls_rule_patcher", PATCHER_PATH)
fail_fast = _load_module("hermes_vpn_fail_fast", PLUGIN_PATH)


def _sample_model() -> dict:
    return {
        "profiles": {
            "prof_on": {"name": "VPN Connected"},
            "prof_off": {"name": "No VPN"},
        },
        "rules": [
            # Should be auto-scoped (matches managed domain)
            {
                "action": "allow",
                "process": "identifier.EQHXZ8M8AV/com.google.Chrome",
                "remote-domains": "chatgpt.com",
                "uid": 999,
            },
            # Should be auto-scoped (matches subdomain in list)
            {
                "action": "allow",
                "process": "identifier.TEST/app",
                "remote-domains": ["api.openai.com"],
                "uid": 999,
            },
            # Should be auto-scoped (matches managed VPN-only process)
            {
                "action": "allow",
                "process": "identifier.EQHXZ8M8AV/com.google.GeminiMacOS",
                "remote-domains": "google.com",
                "uid": 999,
            },
            # Should NOT be scoped (loopback exemption)
            {
                "action": "allow",
                "process": "identifier.EQHXZ8M8AV/com.google.GeminiMacOS",
                "remote-addresses": "127.0.0.1",
                "priority": "high",
                "uid": 999,
            },
            # Should NOT be scoped (local-net exemption)
            {
                "action": "allow",
                "process": "identifier.EQHXZ8M8AV/com.google.GeminiMacOS",
                "remote": "local-net",
                "priority": "high",
                "uid": 999,
            },
            # Should NOT be scoped (unrelated domain)
            {
                "action": "allow",
                "process": "identifier.TEST/browser",
                "remote-domains": "wikipedia.org",
                "uid": 999,
            },
        ],
    }


class TestRulePatcher(unittest.TestCase):
    def setUp(self) -> None:
        self.template = json.loads(TEMPLATE_PATH.read_text(encoding="utf-8"))

    def test_dynamic_profile_resolution_and_idempotency(self) -> None:
        model = _sample_model()
        patched_once, stats1 = patcher.patch_model(
            model,
            self.template,
            uid=1001,
            vpn_profile_name="VPN Connected",
            no_vpn_profile_name="No VPN",
        )
        self.assertEqual(stats1["vpn_profile"]["id"], "prof_on")
        self.assertEqual(stats1["no_vpn_profile"]["id"], "prof_off")
        self.assertEqual(stats1["scoped_existing_allows"], 3)
        self.assertEqual(stats1["injected_managed"], 29)
        self.assertEqual(stats1["output_rules"], 6 + 29)

        # Ensure direction is omitted and uid is set on injected rules
        managed = [r for r in patched_once["rules"] if r.get("notes")]
        self.assertEqual(len(managed), 29)
        for r in managed:
            self.assertNotIn("direction", r)
            self.assertEqual(r["uid"], 1001)
            self.assertEqual(r["origin"], "frontend")

        # Loopback, local-net, and unrelated remain unscoped
        unscoped_after = [
            r for r in patched_once["rules"] if not r.get("notes") and "profile" not in r
        ]
        self.assertEqual(len(unscoped_after), 3)

        # Running a second time is strictly idempotent
        patched_twice, stats2 = patcher.patch_model(
            patched_once,
            self.template,
            uid=1001,
            vpn_profile_name="VPN Connected",
            no_vpn_profile_name="No VPN",
        )
        self.assertEqual(stats2["removed_old_managed"], 29)
        self.assertEqual(stats2["scoped_existing_allows"], 0)
        self.assertEqual(stats2["output_rules"], stats1["output_rules"])
        self.assertEqual(patched_once["rules"], patched_twice["rules"])

    def test_missing_profile_raises(self) -> None:
        model = {"profiles": {"only_one": {"name": "VPN Connected"}}, "rules": []}
        with self.assertRaisesRegex(ValueError, "No VPN"):
            patcher.patch_model(
                model,
                self.template,
                uid=1001,
                vpn_profile_name="VPN Connected",
                no_vpn_profile_name="No VPN",
            )

    def test_tags_filter_and_extra_domain_dedup(self) -> None:
        model = _sample_model()
        patched, stats = patcher.patch_model(
            model,
            self.template,
            uid=1001,
            vpn_profile_name="VPN Connected",
            no_vpn_profile_name="No VPN",
            selected_tags={"ai-services-vpn-only"},
            extra_domains=["*.CustomAI.Example.", "openai.com", "customai.example"],
        )
        self.assertEqual(stats["injected_managed"], 3)
        self.assertEqual(stats["scoped_existing_allows"], 2)  # GeminiMacOS tag excluded
        ai_rules = [r for r in patched["rules"] if r.get("notes") == "ai-services-vpn-only"]
        self.assertEqual(len(ai_rules), 3)
        for r in ai_rules:
            self.assertIn("customai.example", r["remote-domains"])
            self.assertEqual(r["remote-domains"].count("openai.com"), 1)
            self.assertEqual(len(r["remote-domains"]), 53)

    def test_google_auth_and_antigravity_three_binaries(self) -> None:
        model = _sample_model()
        patched_auth, stats_auth = patcher.patch_model(
            model,
            self.template,
            uid=1001,
            vpn_profile_name="VPN Connected",
            no_vpn_profile_name="No VPN",
            selected_tags={"google-auth-vpn-only"},
        )
        self.assertEqual(stats_auth["injected_managed"], 3)
        auth_rules = [r for r in patched_auth["rules"] if r.get("notes") == "google-auth-vpn-only"]
        self.assertEqual(len(auth_rules), 3)
        for r in auth_rules:
            self.assertEqual(r["remote-domains"], ["accounts.google.com", "oauth2.googleapis.com"])

        patched_ag, stats_ag = patcher.patch_model(
            model,
            self.template,
            uid=1001,
            vpn_profile_name="VPN Connected",
            no_vpn_profile_name="No VPN",
            selected_tags={"antigravity-vpn-killswitch"},
        )
        self.assertEqual(stats_ag["injected_managed"], 9)
        ag_procs = {
            r["process"]
            for r in patched_ag["rules"]
            if r.get("notes") == "antigravity-vpn-killswitch"
        }
        self.assertEqual(
            ag_procs,
            {
                "identifier.EQHXZ8M8AV/com.google.antigravity",
                "identifier.EQHXZ8M8AV/com.google.antigravity.helper",
                "identifier.EQHXZ8M8AV/language_server",
            },
        )

    def test_no_scope_existing_flag(self) -> None:
        model = _sample_model()
        _, stats = patcher.patch_model(
            model,
            self.template,
            uid=1001,
            vpn_profile_name="VPN Connected",
            no_vpn_profile_name="No VPN",
            scope_existing=False,
        )
        self.assertEqual(stats["scoped_existing_allows"], 0)

    def test_cli_dry_run_writes_no_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / "model.json"
            out = Path(td) / "out.json"
            inp.write_text(json.dumps(_sample_model()), encoding="utf-8")
            rc = patcher.main(["--input", str(inp), "--output", str(out), "--dry-run"])
            self.assertEqual(rc, 0)
            self.assertFalse(out.exists())


class TestHermesVpnFailFast(unittest.TestCase):
    def test_blocks_online_when_no_vpn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "current_profile"
            state.write_text("No VPN\n", encoding="utf-8")
            with mock.patch.object(fail_fast, "_STATE_FILE", state):
                res = fail_fast._on_pre_llm_call(model="gpt-5")
                self.assertIsNotNone(res)
                assert res is not None
                self.assertEqual(res["action"], "block")
                self.assertIn("gpt-5", res["message"])

    def test_allows_offline_defaults_and_env_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "current_profile"
            state.write_text("No VPN\n", encoding="utf-8")
            with mock.patch.object(fail_fast, "_STATE_FILE", state):
                self.assertIsNone(fail_fast._on_pre_llm_call(model="offline-local"))
                self.assertIsNone(fail_fast._on_pre_llm_call(model="ollama/llama3"))
                self.assertIsNone(fail_fast._on_pre_llm_call(model="local-custom"))
                with mock.patch.dict(os.environ, {"LS_VPN_OFFLINE_MODELS": "my-airgap-model"}):
                    self.assertIsNone(fail_fast._on_pre_llm_call(model="my-airgap-model"))
                with mock.patch.dict(os.environ, {"LS_VPN_OFFLINE_PREFIXES": "corp-local/"}):
                    self.assertIsNone(fail_fast._on_pre_llm_call(model="corp-local/qwen"))

    def test_allows_all_when_vpn_connected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "current_profile"
            state.write_text("VPN Connected\n", encoding="utf-8")
            with mock.patch.object(fail_fast, "_STATE_FILE", state):
                self.assertIsNone(fail_fast._on_pre_llm_call(model="claude-sonnet"))


if __name__ == "__main__":
    unittest.main()
