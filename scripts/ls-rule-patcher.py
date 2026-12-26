#!/usr/bin/env python3
"""Idempotent Little Snitch 6.5 rule patcher for dynamic VPN kill-switch profiles.

Workflow:
  1. Export live model:   sudo littlesnitch export-model > backup.json
  2. Patch cleanly:       python3 scripts/ls-rule-patcher.py --input backup.json --output patched.json
  3. Parse-check ONLY:    sudo littlesnitch restore-model -l patched.json
  4. Apply (keep Term):   sudo littlesnitch restore-model -t patched.json

IMPORTANT: On Little Snitch 6.5, `-t` (`--preserve-terminal-access`) APPLIES the
restore immediately! Use `-l` (`--list-users`) for a non-destructive parse check.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from pathlib import Path
from typing import Any

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "managed-rules.template.json"
LOCAL_EXEMPT_REMOTES = frozenset({"127.0.0.1", "::1", "localhost", "local-net"})


def _find_profile_id(profiles: dict[str, Any], profile_name: str) -> str:
    for profile_id, meta in profiles.items():
        if isinstance(meta, dict) and meta.get("name") == profile_name:
            return profile_id
    available = sorted(
        meta.get("name", "<unnamed>") for meta in profiles.values() if isinstance(meta, dict)
    )
    raise ValueError(
        f"Profile '{profile_name}' not found in model['profiles']. "
        f"Available profiles: {available or ['<none>']}"
    )


def _normalize_domain(domain: str) -> str:
    return domain.strip().lower().lstrip("*.").rstrip(".")


def _domain_matches(candidate: str, managed_domains: set[str]) -> bool:
    norm = _normalize_domain(candidate)
    if not norm:
        return False
    for target in managed_domains:
        if norm == target or norm.endswith("." + target):
            return True
    return False


def _is_local_exempt(rule: dict[str, Any]) -> bool:
    remote = rule.get("remote")
    if isinstance(remote, str) and remote.strip().lower() in LOCAL_EXEMPT_REMOTES:
        return True
    addrs = rule.get("remote-addresses")
    if isinstance(addrs, str) and addrs.strip().lower() in LOCAL_EXEMPT_REMOTES:
        return True
    if isinstance(addrs, list) and addrs:
        if all(isinstance(a, str) and a.strip().lower() in LOCAL_EXEMPT_REMOTES for a in addrs):
            return True
    return False


def _rule_matches_domains(rule: dict[str, Any], managed_domains: set[str]) -> bool:
    if not managed_domains:
        return False
    raw = rule.get("remote-domains")
    if isinstance(raw, str):
        return _domain_matches(raw, managed_domains)
    if isinstance(raw, list):
        return any(isinstance(item, str) and _domain_matches(item, managed_domains) for item in raw)
    return False


def patch_model(
    model: dict[str, Any],
    template: dict[str, Any],
    *,
    uid: int,
    vpn_profile_name: str,
    no_vpn_profile_name: str,
    selected_tags: set[str] | None = None,
    extra_domains: list[str] | None = None,
    scope_existing: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (patched_model, stats) without mutating input dicts."""
    profiles = model.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError("Model JSON is missing a non-empty 'profiles' dictionary.")

    vpn_profile_id = _find_profile_id(profiles, vpn_profile_name)
    no_vpn_profile_id = _find_profile_id(profiles, no_vpn_profile_name)

    template_profiles = template.get("profiles", {})
    profile_name_map = {
        template_profiles.get("on", "VPN Connected"): vpn_profile_id,
        template_profiles.get("off", "No VPN"): no_vpn_profile_id,
        vpn_profile_name: vpn_profile_id,
        no_vpn_profile_name: no_vpn_profile_id,
    }

    rule_sets = template.get("ruleSets", [])
    available_tags = {rs["tag"] for rs in rule_sets}
    if selected_tags is not None:
        unknown = sorted(selected_tags - available_tags)
        if unknown:
            raise ValueError(
                f"Unknown rule-set tag(s): {', '.join(unknown)}. "
                f"Available tags: {', '.join(sorted(available_tags))}"
            )
        active_sets = [rs for rs in rule_sets if rs["tag"] in selected_tags]
    else:
        active_sets = list(rule_sets)

    active_tags = {rs["tag"] for rs in active_sets}
    normalized_extra = sorted({_normalize_domain(d) for d in (extra_domains or []) if _normalize_domain(d)})

    new_managed_rules: list[dict[str, Any]] = []
    managed_vpn_only_processes: set[str] = set()
    managed_domains: set[str] = set()

    for rs in active_sets:
        tag = rs["tag"]
        has_global_deny = any(
            r.get("action") == "deny" and "profileName" not in r and "profile" not in r
            for r in rs.get("rules", [])
        )
        for raw_rule in rs.get("rules", []):
            rule = copy.deepcopy(raw_rule)
            profile_label = rule.pop("profileName", None)
            if profile_label is not None:
                if profile_label not in profile_name_map:
                    raise ValueError(f"Unknown profileName '{profile_label}' in rule set '{tag}'.")
                rule["profile"] = profile_name_map[profile_label]

            if tag == "ai-services-vpn-only" and normalized_extra and "remote-domains" in rule:
                merged = set(rule["remote-domains"])
                merged.update(normalized_extra)
                rule["remote-domains"] = sorted(merged)

            # Match Little Snitch 6.5 native outgoing schema (omit `direction`).
            rule.pop("direction", None)
            rule["notes"] = tag
            rule["origin"] = "frontend"
            rule["uid"] = uid

            if has_global_deny and rule.get("process"):
                managed_vpn_only_processes.add(rule["process"])

            rd = rule.get("remote-domains")
            if isinstance(rd, list):
                for dom in rd:
                    if isinstance(dom, str):
                        managed_domains.add(_normalize_domain(dom))
            elif isinstance(rd, str):
                managed_domains.add(_normalize_domain(rd))

            new_managed_rules.append(rule)

    patched = copy.deepcopy(model)
    existing_rules = patched.get("rules")
    if not isinstance(existing_rules, list):
        raise ValueError("Model JSON is missing a 'rules' list.")

    kept_rules: list[dict[str, Any]] = []
    removed_count = 0
    scoped_count = 0

    for rule in existing_rules:
        if isinstance(rule, dict) and rule.get("notes") in active_tags:
            removed_count += 1
            continue

        if (
            scope_existing
            and isinstance(rule, dict)
            and rule.get("action") == "allow"
            and "profile" not in rule
            and rule.get("notes") not in available_tags
            and not _is_local_exempt(rule)
        ):
            proc_match = bool(rule.get("process")) and rule.get("process") in managed_vpn_only_processes
            domain_match = _rule_matches_domains(rule, managed_domains)
            if proc_match or domain_match:
                rule = copy.deepcopy(rule)
                rule["profile"] = vpn_profile_id
                scoped_count += 1

        kept_rules.append(rule)

    patched["rules"] = kept_rules + new_managed_rules

    stats = {
        "vpn_profile": {"name": vpn_profile_name, "id": vpn_profile_id},
        "no_vpn_profile": {"name": no_vpn_profile_name, "id": no_vpn_profile_id},
        "uid": uid,
        "selected_tags": sorted(active_tags),
        "extra_domains_added": normalized_extra if "ai-services-vpn-only" in active_tags else [],
        "input_rules": len(existing_rules),
        "removed_old_managed": removed_count,
        "scoped_existing_allows": scoped_count,
        "injected_managed": len(new_managed_rules),
        "output_rules": len(patched["rules"]),
    }
    return patched, stats


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Idempotently patch an exported Little Snitch 6.5 JSON model with dynamic VPN kill-switch rules."
    )
    parser.add_argument("--input", required=True, help="Path to exported Little Snitch JSON model.")
    parser.add_argument(
        "--rules",
        default=str(DEFAULT_RULES_PATH),
        help="Path to declarative rules template JSON (default: rules/managed-rules.template.json).",
    )
    parser.add_argument("--output", help="Destination path for patched JSON (required unless --dry-run).")
    parser.add_argument("--uid", type=int, default=os.getuid(), help="Numeric macOS UID (default: current user).")
    parser.add_argument("--vpn-profile", default="VPN Connected", help="Profile name when VPN is active.")
    parser.add_argument("--no-vpn-profile", default="No VPN", help="Profile name when VPN is inactive.")
    parser.add_argument(
        "--tags",
        help="Comma-separated subset of managed rule-set tags to apply (default: all tags in template).",
    )
    parser.add_argument(
        "--extra-domain",
        action="append",
        default=[],
        help="Additional domain to include in ai-services-vpn-only (repeatable).",
    )
    parser.add_argument(
        "--no-scope-existing",
        action="store_true",
        help="Do not auto-scope conflicting No Profile allow rules to the VPN Connected profile.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Parse, patch in memory, and print summary without writing an output file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.dry_run and not args.output:
        parser.error("--output is required unless --dry-run is specified.")

    input_path = Path(args.input).expanduser()
    rules_path = Path(args.rules).expanduser()

    try:
        model = json.loads(input_path.read_text(encoding="utf-8"))
        template = json.loads(rules_path.read_text(encoding="utf-8"))
        selected_tags = (
            {t.strip() for t in args.tags.split(",") if t.strip()} if args.tags else None
        )
        patched, stats = patch_model(
            model,
            template,
            uid=args.uid,
            vpn_profile_name=args.vpn_profile,
            no_vpn_profile_name=args.no_vpn_profile,
            selected_tags=selected_tags,
            extra_domains=args.extra_domain,
            scope_existing=not args.no_scope_existing,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print("=== Little Snitch Rule Patch Summary ===")
    print(f"  VPN profile:            {stats['vpn_profile']['name']} (id={stats['vpn_profile']['id']})")
    print(f"  No VPN profile:         {stats['no_vpn_profile']['name']} (id={stats['no_vpn_profile']['id']})")
    print(f"  UID:                    {stats['uid']}")
    print(f"  Tags applied:           {', '.join(stats['selected_tags'])}")
    if stats["extra_domains_added"]:
        print(f"  Extra domains added:    {', '.join(stats['extra_domains_added'])}")
    print(f"  Rules before:           {stats['input_rules']}")
    print(f"  Old managed removed:    {stats['removed_old_managed']}")
    print(f"  Existing allows scoped: {stats['scoped_existing_allows']}")
    print(f"  Managed rules injected: {stats['injected_managed']}")
    print(f"  Rules after:            {stats['output_rules']}")

    if args.dry_run:
        print("  Mode:                   DRY-RUN (no file written)")
        return 0

    output_path = Path(args.output).expanduser()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(patched, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"  Written to:             {output_path}")
    print("\nNext steps (manual execution required):")
    print("  1. Parse-check ONLY (non-destructive):")
    print(
        f'     sudo /Applications/Little\\ Snitch.app/Contents/Components/littlesnitch restore-model -l "{output_path}"'
    )
    print("  2. Apply live (APPLIES immediately while preserving Terminal access):")
    print(
        f'     sudo /Applications/Little\\ Snitch.app/Contents/Components/littlesnitch restore-model -t "{output_path}"'
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
