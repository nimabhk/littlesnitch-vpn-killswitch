"""End-to-end tests for native/ls-vpn-profile-sync and its test-hook build."""
from __future__ import annotations

import os
import signal
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

NATIVE_DIR = Path(__file__).resolve().parent
REPO_ROOT = NATIVE_DIR.parent
PROD_BIN = NATIVE_DIR / "ls-vpn-profile-sync"
TEST_BIN = NATIVE_DIR / "ls-vpn-profile-sync-test"
BASH_SCRIPT = REPO_ROOT / "scripts" / "ls-vpn-profile-sync.sh"


def _write_mock_sudo(path: Path) -> None:
    script = """#!/usr/bin/env bash
set -u
LOG_FILE="${MOCK_SUDO_LOG:-}"
MODE_FILE="${MOCK_SUDO_MODE_FILE:-}"
if [[ -n "$LOG_FILE" ]]; then
  printf '%s\\n' "$*" >> "$LOG_FILE"
fi
if [[ -n "$MODE_FILE" && -f "$MODE_FILE" ]]; then
  mode="$(cat "$MODE_FILE")"
  if [[ "$mode" == "fail" ]]; then
    echo "mock littlesnitch daemon unavailable" >&2
    exit 1
  fi
fi
exit 0
"""
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _wait_for(predicate, timeout: float = 4.0, step: float = 0.02) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return predicate()


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    return text.splitlines() if text else []


class TestNativeCli(unittest.TestCase):
    def test_help_and_unknown_flag(self) -> None:
        h = subprocess.run([str(PROD_BIN), "--help"], capture_output=True, text=True, timeout=5)
        self.assertEqual(h.returncode, 0)
        self.assertIn("--dry-run", h.stdout)
        self.assertIn("LS_HEARTBEAT_INTERVAL", h.stdout)

        bad = subprocess.run([str(PROD_BIN), "--nope"], capture_output=True, text=True, timeout=5)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("Unknown option", bad.stderr)

    def test_dry_run_matches_bash_and_creates_no_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing_dir = Path(td) / "no-state-here"
            env = os.environ.copy()
            env["LS_STATE_DIR"] = str(missing_dir)
            env["LS_VPN_STATE_FILE"] = str(missing_dir / "current_profile")

            c_res = subprocess.run(
                [str(PROD_BIN), "--dry-run"],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            sh_res = subprocess.run(
                [str(BASH_SCRIPT), "--dry-run"],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(c_res.returncode, 0, c_res.stderr)
            self.assertEqual(sh_res.returncode, 0, sh_res.stderr)
            self.assertFalse(missing_dir.exists())

            c_state = "VPN=ON" if "VPN=ON" in c_res.stdout else "VPN=OFF"
            sh_state = "VPN=ON" if "VPN=ON" in sh_res.stdout else "VPN=OFF"
            self.assertEqual(c_state, sh_state, f"C={c_res.stdout!r} bash={sh_res.stdout!r}")

    def test_status_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_file = Path(td) / "current_profile"
            state_file.write_text("VPN Connected\n", encoding="utf-8")
            env = os.environ.copy()
            env["LS_VPN_STATE_FILE"] = str(state_file)
            res = subprocess.run(
                [str(PROD_BIN), "--status"],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("detected_vpn=", res.stdout)
            self.assertIn("reason=", res.stdout)
            self.assertIn("cached_profile=VPN Connected", res.stdout)

    def test_once_success_and_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            mock_sudo = tmp / "mock_sudo"
            sudo_log = tmp / "sudo.log"
            mode_file = tmp / "mode"
            vpn_state = tmp / "vpn_state"
            state_dir = tmp / "state"
            state_file = state_dir / "current_profile"
            _write_mock_sudo(mock_sudo)

            vpn_state.write_text("ON\n", encoding="utf-8")
            mode_file.write_text("ok\n", encoding="utf-8")
            env = os.environ.copy()
            env.update(
                {
                    "LS_SUDO_BIN": str(mock_sudo),
                    "LS_BIN": "/fake/littlesnitch",
                    "LS_TARGET_UID": "501",
                    "LS_STATE_DIR": str(state_dir),
                    "LS_VPN_STATE_FILE": str(state_file),
                    "LS_VPN_TEST_STATE_FILE": str(vpn_state),
                    "MOCK_SUDO_LOG": str(sudo_log),
                    "MOCK_SUDO_MODE_FILE": str(mode_file),
                }
            )

            ok = subprocess.run(
                [str(TEST_BIN), "--once"],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("VPN=ON -> enforced 'VPN Connected'", ok.stdout)
            self.assertEqual(state_file.read_text(encoding="utf-8"), "VPN Connected\n")
            self.assertEqual(
                _read_lines(sudo_log),
                ["-n /fake/littlesnitch -u 501 profile -a VPN Connected"],
            )

            mode_file.write_text("fail\n", encoding="utf-8")
            vpn_state.write_text("OFF\n", encoding="utf-8")
            fail = subprocess.run(
                [str(TEST_BIN), "--once"],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(fail.returncode, 1)
            self.assertIn("mock littlesnitch daemon unavailable", fail.stderr)
            # Fail-closed even when sudo failed on VPN=OFF.
            self.assertEqual(state_file.read_text(encoding="utf-8"), "No VPN\n")


class TestNativeDaemon(unittest.TestCase):
    def test_daemon_debounce_fail_closed_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            mock_sudo = tmp / "mock_sudo"
            sudo_log = tmp / "sudo.log"
            mode_file = tmp / "mode"
            vpn_state = tmp / "vpn_state"
            state_dir = tmp / "state"
            state_file = state_dir / "current_profile"
            out_log = tmp / "daemon.out"
            err_log = tmp / "daemon.err"
            _write_mock_sudo(mock_sudo)

            vpn_state.write_text("ON\n", encoding="utf-8")
            mode_file.write_text("ok\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "LS_SUDO_BIN": str(mock_sudo),
                    "LS_BIN": "/fake/littlesnitch",
                    "LS_TARGET_UID": "501",
                    "LS_STATE_DIR": str(state_dir),
                    "LS_VPN_STATE_FILE": str(state_file),
                    "LS_VPN_TEST_STATE_FILE": str(vpn_state),
                    "LS_HEARTBEAT_INTERVAL": "2",
                    "LS_DEBOUNCE_MS": "80",
                    "LS_MAX_DEBOUNCE_MS": "200",
                    "MOCK_SUDO_LOG": str(sudo_log),
                    "MOCK_SUDO_MODE_FILE": str(mode_file),
                }
            )

            with out_log.open("w", encoding="utf-8") as fout, err_log.open("w", encoding="utf-8") as ferr:
                proc = subprocess.Popen(
                    [str(TEST_BIN), "--verbose"],
                    env=env,
                    stdout=fout,
                    stderr=ferr,
                    text=True,
                )
                try:
                    # 1) Startup enforces VPN Connected.
                    self.assertTrue(_wait_for(lambda: state_file.exists() and len(_read_lines(sudo_log)) == 1))
                    self.assertEqual(state_file.read_text(encoding="utf-8"), "VPN Connected\n")

                    # 2) Burst of 5 SIGUSR1 events with unchanged state -> coalesced to 1 check, 0 extra sudo calls.
                    for _ in range(5):
                        proc.send_signal(signal.SIGUSR1)
                        time.sleep(0.005)
                    self.assertTrue(
                        _wait_for(lambda: "unchanged VPN=ON" in out_log.read_text(encoding="utf-8"))
                    )
                    time.sleep(0.12)
                    unchanged_count = out_log.read_text(encoding="utf-8").count("unchanged VPN=ON")
                    self.assertEqual(unchanged_count, 1, f"expected coalesced check, got {unchanged_count}")
                    self.assertEqual(len(_read_lines(sudo_log)), 1)

                    # 3) Heartbeat re-enforces even without state change.
                    self.assertTrue(_wait_for(lambda: len(_read_lines(sudo_log)) >= 2, timeout=3.5))

                    # 4) Little Snitch outage during ON -> OFF must fail-closed on state file and rate-limit errors.
                    mode_file.write_text("fail\n", encoding="utf-8")
                    vpn_state.write_text("OFF\n", encoding="utf-8")
                    proc.send_signal(signal.SIGUSR1)
                    self.assertTrue(
                        _wait_for(lambda: "ERROR activating 'No VPN'" in err_log.read_text(encoding="utf-8"))
                    )
                    self.assertEqual(state_file.read_text(encoding="utf-8"), "No VPN\n")

                    # Wait past a heartbeat and ensure duplicate error is suppressed.
                    prev_sudo_calls = len(_read_lines(sudo_log))
                    self.assertTrue(
                        _wait_for(lambda: len(_read_lines(sudo_log)) > prev_sudo_calls, timeout=3.5)
                    )
                    err_count = err_log.read_text(encoding="utf-8").count("ERROR activating 'No VPN'")
                    self.assertEqual(err_count, 1, f"expected rate-limited error, got:\n{err_log.read_text()}")

                    # 5) Little Snitch outage during OFF -> ON must NOT promote state file to VPN Connected.
                    vpn_state.write_text("ON\n", encoding="utf-8")
                    proc.send_signal(signal.SIGUSR1)
                    self.assertTrue(
                        _wait_for(lambda: "ERROR activating 'VPN Connected'" in err_log.read_text(encoding="utf-8"))
                    )
                    self.assertEqual(state_file.read_text(encoding="utf-8"), "No VPN\n")

                    # 6) Automatic recovery when sudo succeeds again.
                    mode_file.write_text("ok\n", encoding="utf-8")
                    proc.send_signal(signal.SIGUSR1)
                    self.assertTrue(
                        _wait_for(lambda: "RECOVERED: VPN=ON" in out_log.read_text(encoding="utf-8"))
                    )
                    self.assertEqual(state_file.read_text(encoding="utf-8"), "VPN Connected\n")

                    # 7) Clean SIGTERM exit and no leftover .tmp.* files.
                    proc.send_signal(signal.SIGTERM)
                    rc = proc.wait(timeout=3.0)
                    self.assertEqual(rc, 0)
                    leftovers = list(state_dir.glob("*.tmp.*"))
                    self.assertEqual(leftovers, [])
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=2.0)

    def test_max_debounce_bounds_continuous_burst(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            mock_sudo = tmp / "mock_sudo"
            mode_file = tmp / "mode"
            vpn_state = tmp / "vpn_state"
            state_dir = tmp / "state"
            state_file = state_dir / "current_profile"
            out_log = tmp / "daemon.out"
            _write_mock_sudo(mock_sudo)

            vpn_state.write_text("ON\n", encoding="utf-8")
            mode_file.write_text("ok\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "LS_SUDO_BIN": str(mock_sudo),
                    "LS_BIN": "/fake/littlesnitch",
                    "LS_TARGET_UID": "501",
                    "LS_STATE_DIR": str(state_dir),
                    "LS_VPN_STATE_FILE": str(state_file),
                    "LS_VPN_TEST_STATE_FILE": str(vpn_state),
                    "LS_HEARTBEAT_INTERVAL": "60",
                    "LS_DEBOUNCE_MS": "120",
                    "LS_MAX_DEBOUNCE_MS": "220",
                }
            )

            err_log = tmp / "daemon.err"
            with out_log.open("w", encoding="utf-8") as fout, err_log.open("w", encoding="utf-8") as ferr:
                proc = subprocess.Popen(
                    [str(TEST_BIN), "--verbose"],
                    env=env,
                    stdout=fout,
                    stderr=ferr,
                    text=True,
                )
                try:
                    self.assertTrue(_wait_for(lambda: state_file.exists()))
                    start = time.monotonic()
                    # Keep sending SIGUSR1 every 40ms (< debounce 120ms) for 480ms.
                    while time.monotonic() - start < 0.48:
                        proc.send_signal(signal.SIGUSR1)
                        time.sleep(0.04)
                    self.assertTrue(
                        _wait_for(lambda: "unchanged VPN=ON" in out_log.read_text(encoding="utf-8"), timeout=1.0)
                    )
                    proc.send_signal(signal.SIGTERM)
                    self.assertEqual(proc.wait(timeout=3.0), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=2.0)

    def test_on_to_off_fails_closed_immediately_without_debounce(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            mock_sudo = tmp / "mock_sudo"
            mode_file = tmp / "mode"
            vpn_state = tmp / "vpn_state"
            state_dir = tmp / "state"
            state_file = state_dir / "current_profile"
            out_log = tmp / "daemon.out"
            err_log = tmp / "daemon.err"
            _write_mock_sudo(mock_sudo)

            vpn_state.write_text("ON\n", encoding="utf-8")
            mode_file.write_text("ok\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "LS_SUDO_BIN": str(mock_sudo),
                    "LS_BIN": "/fake/littlesnitch",
                    "LS_TARGET_UID": "501",
                    "LS_STATE_DIR": str(state_dir),
                    "LS_VPN_STATE_FILE": str(state_file),
                    "LS_VPN_TEST_STATE_FILE": str(vpn_state),
                    "LS_HEARTBEAT_INTERVAL": "60",
                    "LS_DEBOUNCE_MS": "600",
                    "LS_MAX_DEBOUNCE_MS": "800",
                }
            )

            with out_log.open("w", encoding="utf-8") as fout, err_log.open("w", encoding="utf-8") as ferr:
                proc = subprocess.Popen(
                    [str(TEST_BIN), "--verbose"],
                    env=env,
                    stdout=fout,
                    stderr=ferr,
                    text=True,
                )
                try:
                    self.assertTrue(_wait_for(lambda: state_file.exists() and state_file.read_text(encoding="utf-8") == "VPN Connected\n"))
                    vpn_state.write_text("OFF\n", encoding="utf-8")
                    t0 = time.monotonic()
                    proc.send_signal(signal.SIGUSR1)
                    self.assertTrue(
                        _wait_for(
                            lambda: state_file.read_text(encoding="utf-8") == "No VPN\n",
                            timeout=1.0,
                            step=0.005,
                        )
                    )
                    elapsed_ms = (time.monotonic() - t0) * 1000.0
                    self.assertLess(elapsed_ms, 250.0, f"expected immediate fail-closed (<250ms), got {elapsed_ms:.1f}ms")
                    self.assertIn("trigger=route-event-fail-closed", out_log.read_text(encoding="utf-8"))
                    proc.send_signal(signal.SIGTERM)
                    self.assertEqual(proc.wait(timeout=3.0), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=2.0)

    def test_error_retry_recovers_fast_without_waiting_for_heartbeat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            mock_sudo = tmp / "mock_sudo"
            mode_file = tmp / "mode"
            vpn_state = tmp / "vpn_state"
            state_dir = tmp / "state"
            state_file = state_dir / "current_profile"
            out_log = tmp / "daemon.out"
            err_log = tmp / "daemon.err"
            _write_mock_sudo(mock_sudo)

            vpn_state.write_text("OFF\n", encoding="utf-8")
            mode_file.write_text("fail\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "LS_SUDO_BIN": str(mock_sudo),
                    "LS_BIN": "/fake/littlesnitch",
                    "LS_TARGET_UID": "501",
                    "LS_STATE_DIR": str(state_dir),
                    "LS_VPN_STATE_FILE": str(state_file),
                    "LS_VPN_TEST_STATE_FILE": str(vpn_state),
                    "LS_HEARTBEAT_INTERVAL": "60",
                    "LS_ERROR_RETRY_MS": "150",
                    "MOCK_SUDO_MODE_FILE": str(mode_file),
                }
            )

            with out_log.open("w", encoding="utf-8") as fout, err_log.open("w", encoding="utf-8") as ferr:
                proc = subprocess.Popen(
                    [str(TEST_BIN), "--verbose"],
                    env=env,
                    stdout=fout,
                    stderr=ferr,
                    text=True,
                )
                try:
                    self.assertTrue(
                        _wait_for(
                            lambda: "ERROR activating 'No VPN'" in err_log.read_text(encoding="utf-8"),
                            timeout=2.0,
                        )
                    )
                    t0 = time.monotonic()
                    mode_file.write_text("ok\n", encoding="utf-8")
                    self.assertTrue(
                        _wait_for(
                            lambda: "RECOVERED: VPN=OFF" in out_log.read_text(encoding="utf-8"),
                            timeout=2.0,
                            step=0.02,
                        )
                    )
                    elapsed = time.monotonic() - t0
                    self.assertLess(elapsed, 2.0, f"expected fast retry recovery (<2.0s), got {elapsed:.2f}s")
                    self.assertIn("trigger=error-retry", out_log.read_text(encoding="utf-8"))
                    proc.send_signal(signal.SIGTERM)
                    self.assertEqual(proc.wait(timeout=3.0), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=2.0)

    def test_fail_closed_on_sigterm_enforces_no_vpn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            mock_sudo = tmp / "mock_sudo"
            mode_file = tmp / "mode"
            vpn_state = tmp / "vpn_state"
            state_dir = tmp / "state"
            state_file = state_dir / "current_profile"
            out_log = tmp / "daemon.out"
            err_log = tmp / "daemon.err"
            _write_mock_sudo(mock_sudo)

            vpn_state.write_text("ON\n", encoding="utf-8")
            mode_file.write_text("ok\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "LS_SUDO_BIN": str(mock_sudo),
                    "LS_BIN": "/fake/littlesnitch",
                    "LS_TARGET_UID": "501",
                    "LS_STATE_DIR": str(state_dir),
                    "LS_VPN_STATE_FILE": str(state_file),
                    "LS_VPN_TEST_STATE_FILE": str(vpn_state),
                    "LS_HEARTBEAT_INTERVAL": "60",
                    "LS_FAIL_CLOSED_ON_SIGTERM": "1",
                }
            )

            with out_log.open("w", encoding="utf-8") as fout, err_log.open("w", encoding="utf-8") as ferr:
                proc = subprocess.Popen(
                    [str(TEST_BIN), "--verbose"],
                    env=env,
                    stdout=fout,
                    stderr=ferr,
                    text=True,
                )
                try:
                    self.assertTrue(
                        _wait_for(
                            lambda: state_file.exists() and state_file.read_text(encoding="utf-8") == "VPN Connected\n",
                            timeout=2.0,
                        )
                    )
                    proc.send_signal(signal.SIGTERM)
                    rc = proc.wait(timeout=3.0)
                    self.assertEqual(rc, 0)
                    self.assertEqual(state_file.read_text(encoding="utf-8"), "No VPN\n")
                    self.assertIn("trigger=shutdown-fail-closed", out_log.read_text(encoding="utf-8"))
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=2.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
