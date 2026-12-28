"""Unit tests for scripts/ls-vpn-profile-sync.sh using mocked macOS network binaries."""
from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "ls-vpn-profile-sync.sh"


class TestDetectVpn(unittest.TestCase):
    def _run_with_mocks(
        self,
        *,
        args: list[str],
        ifconfig_out: str = "",
        route_default: str = "en1",
        route_1_1_1_1: str = "en1",
        route_128_0_0_1: str = "en1",
        netstat_out: str = "",
        scutil_out: str = "",
        state_dir: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as mock_bin:
            bin_dir = Path(mock_bin)

            def write_mock(name: str, body: str) -> None:
                p = bin_dir / name
                p.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8")
                p.chmod(p.stat().st_mode | stat.S_IEXEC)

            write_mock(
                "ifconfig",
                f"cat <<'EOF'\n{ifconfig_out}\nEOF\n",
            )
            write_mock(
                "route",
                f"""case "${{3:-}}" in
  default)   echo "   interface: {route_default}" ;;
  1.1.1.1)   echo "   interface: {route_1_1_1_1}" ;;
  128.0.0.1) echo "   interface: {route_128_0_0_1}" ;;
esac
""",
            )
            write_mock(
                "netstat",
                f"cat <<'EOF'\n{netstat_out}\nEOF\n",
            )
            write_mock(
                "scutil",
                f"cat <<'EOF'\n{scutil_out}\nEOF\n",
            )

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
            if state_dir is not None:
                env["LS_STATE_DIR"] = str(state_dir)
                env["LS_VPN_STATE_FILE"] = str(state_dir / "current_profile")

            return subprocess.run(
                [str(SCRIPT), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )

    def test_full_tunnel_default_route_on_utun(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="utun4: flags=8051<UP>\n\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffffff",
            route_default="utun4",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=ON", res.stdout)

    def test_split_default_pair_on_utun(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="utun5: flags=8051<UP>\n\tinet 10.0.0.2 --> 10.0.0.1 netmask 0xffffffff",
            route_default="en1",
            netstat_out=(
                "Destination        Gateway            Flags               Netif\n"
                "0/1                utun5              UScg                utun5\n"
                "128.0/1            utun5              USc                 utun5"
            ),
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=ON", res.stdout)

    def test_multi_prefix_adguard_style_on_utun(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="utun6: flags=8051<UP>\n\tinet 172.16.0.2 --> 127.1.1.1 netmask 0xffffffff",
            route_default="en1",
            route_1_1_1_1="utun6",
            route_128_0_0_1="utun6",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=ON", res.stdout)

    def test_broad_public_prefixes_immune_to_host_override(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="utun4: flags=8051<UP>\n\tinet 172.16.209.2 --> 127.1.1.1 netmask 0xffffffff",
            route_default="en1",
            route_1_1_1_1="en1",
            route_128_0_0_1="utun4",
            netstat_out=(
                "Routing tables\n"
                "\n"
                "Internet:\n"
                "Destination        Gateway            Flags               Netif Expire\n"
                "1                  link#28            USc                 utun4\n"
                "128.0/3            link#28            USc                 utun4\n"
            ),
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=ON", res.stdout)

    def test_private_rfc1918_both_halves_returns_off(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="utun7: flags=8051<UP>\n\tinet 10.20.0.2 --> 10.20.0.1 netmask 0xffffffff",
            route_default="en1",
            route_1_1_1_1="en1",
            route_128_0_0_1="en1",
            netstat_out=(
                "Routing tables\n"
                "\n"
                "Internet:\n"
                "Destination        Gateway            Flags               Netif Expire\n"
                "10/8               utun7              USc                 utun7\n"
                "192.168/16         utun7              USc                 utun7\n"
            ),
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=OFF", res.stdout)

    def test_non_exit_utun_with_ipv4_returns_off(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="utun7: flags=8051<UP>\n\tinet 100.64.0.5 --> 100.64.0.5 netmask 0xffffffff",
            route_default="en1",
            route_1_1_1_1="en1",
            route_128_0_0_1="en1",
            scutil_out="* (Disconnected) 1234-ABCD \"Work VPN\"",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=OFF", res.stdout)

    def test_ipv6_link_local_only_utun_returns_off(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="utun0: flags=8051<UP>\n\tinet6 fe80::1%utun0 prefixlen 64 scopeid 0x10",
            route_default="utun0",
            scutil_out="",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=OFF", res.stdout)

    def test_scutil_connected_fallback(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="en1: flags=8863<UP>\n\tinet 192.168.1.50 netmask 0xffffff00",
            scutil_out="* (Connected)      1234-ABCD \"System IKEv2\"",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=ON", res.stdout)

    def test_scutil_disconnected_returns_off(self) -> None:
        res = self._run_with_mocks(
            args=["--dry-run"],
            ifconfig_out="en1: flags=8863<UP>\n\tinet 192.168.1.50 netmask 0xffffff00",
            scutil_out="* (Disconnected)   1234-ABCD \"System IKEv2\"",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("VPN=OFF", res.stdout)

    def test_help_and_unknown_flag(self) -> None:
        help_res = subprocess.run([str(SCRIPT), "--help"], capture_output=True, text=True, timeout=10)
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("--dry-run", help_res.stdout)
        self.assertIn("--status", help_res.stdout)

        bad_res = subprocess.run([str(SCRIPT), "--nope"], capture_output=True, text=True, timeout=10)
        self.assertEqual(bad_res.returncode, 2)
        self.assertIn("Unknown option", bad_res.stderr)

    def test_dry_run_does_not_create_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing_dir = Path(td) / "nonexistent-state"
            res = self._run_with_mocks(args=["--dry-run"], state_dir=missing_dir)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(missing_dir.exists())


if __name__ == "__main__":
    unittest.main()
