"""Check the pinned TCP canary against a temporary sysfs and an inert smoke stub."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("canary", Path(__file__).with_name("kpctl-cve-check.py"))
canary = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(canary)


class CanaryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.module = "kpctl_6_8_0_136_generic_v1"
        self.live = self.root / "sys/kernel/livepatch" / self.module
        self.sha = hashlib.sha256(b"fixture").hexdigest()
        for name, content in {
            "proc/sys/kernel/osrelease": canary.ABI,
            "proc/version_signature": "Ubuntu 6.8.0-136.136-generic 6.8.12",
            "proc/sys/kernel/random/boot_id": "boot-1",
            "proc/sys/kernel/tainted": str(1 << 15),
            canary.EFI_VAR: "\x07\0\0\0\x01",
            f"var/lib/kpatch/{canary.ABI}/{self.module}.ko": "fixture",
            self.live / "enabled": "1",
            self.live / "transition": "0",
        }.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        for fn in canary.FUNCTIONS:
            (self.live / "vmlinux" / (fn + ",1")).mkdir(parents=True)
        device = self.root / "sys/bus/pci/devices/0000:00:01.0"
        device.mkdir(parents=True)
        (device / "driver").symlink_to("../../drivers/mlx5_vfio_pci")
        smoke = patch.object(canary, "mapped_tcp_smoke")
        self.smoke = smoke.start()
        self.addCleanup(smoke.stop)

    def test_inventory_only(self):
        code, result = canary.evidence(self.root, None, None)
        self.assertEqual((code, result["status"]), (4, "UNVERIFIED"))
        self.assertEqual(result["vfio"], {"0000:00:01.0": "mlx5_vfio_pci"})
        self.smoke.assert_not_called()

    def test_wrong_kernel_or_package(self):
        for path in ["proc/version_signature", "proc/sys/kernel/osrelease"]:
            original = (self.root / path).read_text()
            (self.root / path).write_text("7.0.0-48-generic")
            code, result = canary.evidence(self.root, self.module, self.sha)
            self.assertEqual((code, result["status"]), (3, "NOT_APPLICABLE"))
            (self.root / path).write_text(original)
        self.smoke.assert_not_called()

    def test_preconditions(self):
        for path, bad in [(self.live / "transition", "1"), (self.live / "enabled", "0"),
                          (self.root / canary.EFI_VAR, ""), (self.root / "proc/sys/kernel/tainted", "16"),
                          (self.root / "proc/sys/kernel/tainted", "512")]:
            with self.subTest(path=path):
                old = path.read_text()
                path.write_text(bad)
                self.assertEqual(canary.evidence(self.root, self.module, self.sha)[0], 1)
                path.write_text(old)
        self.assertEqual(canary.evidence(self.root, self.module, "0" * 64)[0], 1)
        (self.live / "vmlinux/tcp_v6_syn_recv_sock,1").rmdir()
        self.assertEqual(canary.evidence(self.root, self.module, self.sha)[0], 1)
        self.smoke.assert_not_called()

    def test_recheck_after_smoke(self):
        self.smoke.side_effect = lambda: (self.live / "transition").write_text("1")
        self.assertEqual(canary.evidence(self.root, self.module, self.sha)[0], 1)
        self.smoke.assert_called_once()

    def test_smoke_does_not_certify_cve(self):
        code, result = canary.evidence(self.root, self.module, self.sha)
        self.assertEqual((code, result["status"], result["cve_effect"]), (0, "SMOKE_OK", "UNVERIFIED"))
        self.smoke.assert_called_once()
