"""Exercise the Ubuntu installer with a private filesystem and no service manager."""

import fcntl
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


STUBS = r"""
id() { echo 0; }
uname() { echo fixture; }
systemd-detect-virt() { echo none; }
sync() { :; }
python3() { :; }
guard="$ROOT/etc/systemd/system/kpatch.service.d"
agent="$ROOT/usr/local/bin/kpctl-agent"
check_guard() {
  echo "$*" >> "$ROOT/calls"
  if [[ ! -f "$guard/kpctl-disabled" || ! -f "$ROOT/reloaded" ]] ||
     ! grep -Fxq "ConditionPathExists=!$guard/kpctl-disabled" "$guard/90-kpctl.conf" ||
     ! grep -Fxq "ExecStart=$agent -load-cached" "$guard/90-kpctl.conf"; then
    touch "$ROOT/unguarded"
  fi
}
dpkg() {
  check_guard dpkg "$@"
  if [[ $1 == --audit ]]; then echo pending; else [[ $MODE != dpkg ]]; fi
}
apt-get() { check_guard apt-get "$@"; [[ $1 != install || $MODE != apt ]]; }
apt-cache() { check_guard apt-cache "$@"; echo 'Candidate: 1.0'; }
apt-mark() { check_guard apt-mark "$@"; }
dpkg-query() { check_guard dpkg-query "$@"; [[ $MODE == owned ]]; }
sha256sum() {
  if [[ $MODE == custom ]]; then command sha256sum "$@"
  else echo "508811be063004bcb9f6c02172bdeba332e69ecaaa15cf42509d016520278a1b  $1"; fi
}
systemctl() {
  case "$*" in
    daemon-reload) touch "$ROOT/reloaded" ;;
    "show kpatch.service -p LoadState --value")
      if [[ $MODE == existing ]]; then echo loaded; else echo not-found; fi ;;
    "show kpatch.service "*)
      check_guard "$@"
      start="ExecStart={ path=$agent ; argv[]=$agent -load-cached ; ignore_errors=no ; status=0/0 }"
      extra='{ path=/sbin/kpatch ; argv[]=/sbin/kpatch load --all ; ignore_errors=no ; status=0/0 }'
      case "$MODE" in
        existing|override) echo "ExecStart=$extra" ;;
        extra) echo "$start ; $extra" ;;
        hook) echo "$start"; echo "ExecStartPre=$extra" ;;
        args) echo "${start/-load-cached/-load-cached -once}" ;;
        late) if [[ -f "$ROOT/restarted" ]]; then echo "ExecStart=$extra"; else echo "$start"; fi ;;
        *) echo "$start" ;;
      esac ;;
    "restart kpctl-agent") check_guard "$@"; touch "$ROOT/restarted"; [[ $MODE != restart ]] ;;
    "enable "*|"stop "*) check_guard "$@" ;;
    *) return 99 ;;
  esac
}
"""


class InstallGuardTest(unittest.TestCase):
    def install(self, mode):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        unit = root / "etc/systemd/system"
        local = root / "usr/local/sbin"
        for folder in (unit, local, root/"usr/local/bin", root/"sys/kernel/livepatch",
                       root/"lib/modules/fixture", root/"run/systemd/system", root/"tools"):
            folder.mkdir(parents=True)
        (root/"etc/os-release").write_text("ID=ubuntu\nVERSION_ID=24.04\n")
        for tool in "cat chmod cmp dirname flock grep install mkdir mktemp mv rm sha256sum touch".split():
            (root/"tools"/tool).symlink_to(shutil.which(tool))
        (root/"kpctl-agent").write_text('#!/bin/bash\n[[ $MODE != once ]]\n')
        (root/"kpctl-agent.service").touch()
        (root/"reboot-hook.example.sh").touch()
        if mode in ("owned", "custom", "bundle"):
            (local/"kpatch").write_text("original")
            (local/"kpatch").chmod(0o755)
            (root/"kpatch").write_text("new")
            (root/"kpatch.service").touch()
            (unit/"kpatch.service").touch()
        if mode == "locked":
            dropin = unit/"kpatch.service.d"
            dropin.mkdir()
            (dropin/"kpctl-disabled").touch()
            fd = os.open(dropin, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX)

        installer = Path(__file__).with_name("install-agent.sh").read_text()
        installer = re.sub(r"/(?:etc|usr/local|sys|boot|lib/modules|run|var)/",
                           lambda m: str(root) + m.group(), installer)
        result = subprocess.run([shutil.which("bash"), "-c", STUBS + installer,
                                 str(root/"install-agent.sh"), "https://fixture", "token"],
                                env={"ROOT": str(root), "MODE": mode,
                                     "PATH": f"{root}/tools:{local}"}, capture_output=True, text=True)
        self.assertFalse((root/"unguarded").exists(), result)
        success = mode in ("ok", "owned", "custom", "bundle")
        self.assertEqual(result.returncode == 0, success, result)
        self.assertEqual((unit/"kpatch.service.d/kpctl-disabled").exists(), not success, result)
        return root

    def test_dpkg_recovery_and_install_are_guarded_until_restart(self):
        calls = (self.install("ok")/"calls").read_text()
        self.assertIn("dpkg --configure -a", calls)
        self.assertIn("apt-get install", calls)
        self.assertIn("restart kpctl-agent", calls)

    def test_failed_install_leaves_persistent_guard(self):
        for mode in ("dpkg", "apt", "once", "restart"):
            with self.subTest(mode=mode):
                self.install(mode)

    def test_concurrent_uninstall_keeps_its_guard(self):
        self.assertFalse((self.install("locked")/"calls").exists())

    def test_conflicting_effective_start_keeps_guard(self):
        for mode in ("existing", "override", "extra", "hook", "args", "late"):
            with self.subTest(mode=mode):
                calls = (self.install(mode)/"calls").read_text()
                if mode == "existing":
                    self.assertNotIn("dpkg", calls)

    def test_upgrade_only_known_non_package_bundle(self):
        for mode in ("owned", "custom", "bundle"):
            with self.subTest(mode=mode):
                kpatch = self.install(mode)/"usr/local/sbin/kpatch"
                self.assertEqual(kpatch.read_text(), "new" if mode == "bundle" else "original")
