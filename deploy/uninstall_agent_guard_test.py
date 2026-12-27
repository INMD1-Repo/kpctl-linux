"""Run the uninstaller against a temporary host, including refusal and restart."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("uninstall-agent.sh").read_text()
STUBS = r"""
id() { echo 0; }
sync() { :; }
apt-mark() { :; }
systemctl() {
  echo "$*" >> "$ROOT/calls"
  case "$1" in
    is-active) test -e "$ROOT/running" ;;
    start) touch "$ROOT/running" ;;
    stop)
      rm "$ROOT/running"
      if [[ "$MODE" = pending-after-stop ]]; then
        echo '{"pending_reboot":{"id":3}}' > "$ROOT/var/lib/kpctl-agent/state.json"
      fi ;;
    disable|daemon-reload) : ;;
    *) return 98 ;;
  esac
}
"""


class UninstallGuardTest(unittest.TestCase):
    def run_fixture(self, mode, running=True, blocked=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        state = root / "var/lib/kpctl-agent"
        guard = root / "etc/systemd/system/kpatch.service.d"
        for folder in (state, guard, root/"sys/kernel/livepatch"):
            folder.mkdir(parents=True)
        (root/"etc/os-release").write_text("ID=ubuntu\n")
        (guard/"90-kpctl.conf").touch()
        (guard.parent/"kpctl-agent.service").touch()
        if running:
            (root/"running").touch()
        marker = guard/"kpctl-disabled"
        if blocked:
            marker.touch()
        attempts = {"c"*64: {"boot_id": "old", "name": "kpctl_old", "kernel": "old"}}
        raw = json.dumps(dict(host_token="secret", load_attempts=attempts, version=8))
        if mode == "corrupt":
            raw = "{"
        if mode == "pending":
            raw = '{"boot_finalizing":true}'
        path = state/"state.json"
        path.write_text(raw)
        script = re.sub(r"/(?:etc|usr/local|sys|var)/", lambda m: tmp.name + m.group(), SCRIPT)
        fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            if mode == "busy":
                fcntl.flock(fd, fcntl.LOCK_EX)
            res = subprocess.run(["bash", "-s", "--"], input=STUBS + script, text=True,
                                 env={"ROOT": tmp.name, "MODE": mode, "PATH": os.environ["PATH"]},
                                 capture_output=True)
        finally:
            os.close(fd)
        self.assertTrue((guard/"90-kpctl.conf").exists())
        calls = (root/"calls").read_text() if (root/"calls").exists() else ""
        if mode == "ok":
            self.assertEqual(res.returncode, 0, res)
            self.assertTrue(marker.exists())
            self.assertFalse((root/"running").exists())
            self.assertEqual(json.loads(path.read_text()), {"load_attempts": attempts})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertIn("disable kpatch.service", calls)
        else:
            self.assertNotEqual(res.returncode, 0, res)
            self.assertEqual((root/"running").exists(), running, res)
            self.assertEqual(marker.exists(), blocked, res)
            self.assertNotIn("disable", calls)
            if mode == "pending-after-stop":
                self.assertIn("start kpctl-agent", calls)
                self.assertIn("pending_reboot", path.read_text())
            else:
                self.assertEqual(path.read_text(), raw)

    def test_minimal_ledger_survives_removal(self):
        self.run_fixture("ok")

    def test_refusal_preserves_running_and_enabled_state(self):
        for mode in ("pending", "pending-after-stop", "busy", "corrupt"):
            with self.subTest(mode=mode):
                self.run_fixture(mode)
        self.run_fixture("busy", running=False, blocked=True)
