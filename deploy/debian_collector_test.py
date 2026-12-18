"""Exercise real signed Git tags, dpkg-source, Go range selection and worker submission."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from debian_collector import Collection, configure
from debian_history import verified_tag
from debian_history_test import commit, git
from native_inputs import digest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("native", HERE / "kpctl-native-builder.py")
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)


def call(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.DEVNULL)


class Client:
    def __init__(self, channel):
        self.channel = channel
        self.sent = []
        self.results = []

    def request(self, path, data=None):
        if path.endswith("/debian-policy"):
            return dict(tracker="1" * 64, decisions={c: dict(channel=self.channel, reason="fixture") for c in data["cves"]},
                        expected=["CVE-2026-8888", "CVE-2026-9999"])
        if "/known" in path:
            return {}
        if path.endswith("/trials"):
            self.results.append(data)
            return
        if path.endswith("/discovered"):
            self.sent.append(data)
            return dict(job_id=1)
        raise AssertionError(path)


class CollectorTest(unittest.TestCase):
    def test_legacy_updater_files_mode(self):
        # A previous kpctl can deploy only these two Python files on the first upgrade.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("kpctl-native-builder.py", "native_inputs.py"):
                shutil.copyfile(HERE / name, root / name)
            (root / "plan").write_text(json.dumps(dict(distro="debian", release="12", revision="a")))
            (root / "proof").write_text(json.dumps(dict(revision="a", track="fixture")))
            (root / "worker").write_text(json.dumps(dict(builder="test")))
            program = """
import os, runpy, sys
sys.path.insert(0, os.getcwd())
main = runpy.run_path("kpctl-native-builder.py")["main"]
main.__globals__["Controller"] = lambda config: None
def poll(client, plan, *args, **kwargs):
    assert plan["debian_collector"] == "files"
    assert "debian_collector" not in sys.modules
    print("polled")
main.__globals__["work_once"] = poll
main()
"""
            result = subprocess.check_output([sys.executable, "-I", "-B", "-c", program, "work", "--plan", "plan",
                                              "--proof", "proof", "--controller", "worker", "--cache", ".",
                                              "--work-dir", ".", "--fetch"], cwd=root, text=True)
            self.assertEqual(result.strip(), "polled")

    def test_mode(self):
        plan = {"release": "12"}
        self.assertIs(configure(plan, {}), plan)
        self.assertEqual(configure(dict(plan, debian_collector="commits"),
                                   {"debian_collector": "files"})["debian_collector"], "files")
        with self.assertRaises(ValueError):
            configure(plan, {"debian_collector": "commit"})
        with self.assertRaises(ValueError):
            configure(plan, {"debian_collector": "commits"})

    def package(self, number):
        version = f"6.1.{number}-1"
        tag = f"v6.1.{number}"
        git(self.repo, "tag", "-s", "-m", "signed release", tag)
        top = self.pool / f"linux-6.1.{number}"
        shutil.copytree(self.repo, top, ignore=shutil.ignore_patterns(".git", "nonfree"))
        call("tar", "-cJf", f"linux_6.1.{number}.orig.tar.xz", top.name, cwd=self.pool)
        deb = top / "debian"
        (deb / "source").mkdir(parents=True)
        (deb / "source/format").write_text("3.0 (quilt)\n")
        (deb / "changelog").write_text(f"linux ({version}) unstable; urgency=medium\n\n  * sample\n\n"
                                       " -- Test <test@localhost>  Thu, 01 Jan 2026 00:00:00 +0000\n")
        (deb / "control").write_text("Source: linux\nSection: kernel\nPriority: optional\n"
                                     "Maintainer: Test <test@localhost>\n\nPackage: linux-test\n"
                                     "Architecture: amd64\nDescription: testing\n")
        (deb / "rules").write_text("#!/usr/bin/make -f\n")
        (deb / "rules").chmod(0o755)
        (deb / "patches").mkdir()
        (deb / "patches/series").write_text("local.patch\n")
        (deb / "patches/local.patch").write_text("--- a/net/local.c\n+++ b/net/local.c\n@@ -1 +1 @@\n-a\n+b\n")
        call("dpkg-source", "--before-build", top)
        call("dpkg-source", "-b", top, cwd=self.pool)
        dsc = self.pool / f"linux_{version}.dsc"
        extracted = self.root / str(number)
        call("dpkg-source", "-x", dsc, extracted)
        revision = git(self.repo, "rev-parse", "HEAD")
        plan = dict(distro="debian", release="12", stable_git=str(self.repo), stable_keyring=str(self.keyring),
                    git=str(self.repo), suite="bookworm", abi="6.1.0-50-amd64", version=version,
                    revision=revision, vulns_git=str(self.feed))
        return plan, dict(source=extracted, proof=dict(revision=revision, source_sha256=digest(dsc), track="fixture"))

    @unittest.skipUnless(all(shutil.which(t) for t in ("dpkg-source", "gpg", "gpgv", "go")), "need package and signing tools")
    def test_signed_history_to_trial(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.root = root = Path(tmp)
            self.repo, self.pool, self.feed = root / "repo", root / "bookworm", root / "feed"
            self.keyring = root / "trusted.gpg"
            home = root / "gnupg"
            home.mkdir(mode=0o700)
            with patch.dict(os.environ, GNUPGHOME=str(home), PATH=tmp + os.pathsep + os.environ["PATH"]):
                call("go", "build", "-o", root / "kpctl-builder", "./cmd/kpctl-builder", cwd=HERE.parent)
                call("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key",
                     "test <test@example.org>", "ed25519", "sign", "1d")
                self.keyring.write_bytes(subprocess.check_output(["gpg", "--export"]))
                self.pool.mkdir()
                (self.repo / "net").mkdir(parents=True)
                git(self.repo, "init", "-q")
                (self.repo / "nonfree").write_text("excluded\n")
                (self.repo / "net/local.c").write_text("a\n")
                src = self.repo / "net/x.c"
                # Same file, separate hunks. Only the second edit is a fixing ID.
                body = "int unrelated = 1;\n" + "\n" * 8 + "int check(void)\n{\n int x = 0;\n x++;\n return 1;\n}\n"
                src.write_text(body)
                commit(self.repo, "base")
                base, inputs = self.package(176)
                body = body.replace("unrelated = 1", "unrelated = 2")
                src.write_text(body)
                commit(self.repo, "unrelated")
                src.write_text(body.replace("return 1", "return 2"))
                fix = commit(self.repo, "fix")
                fixed, target = self.package(177)
                git(self.repo, "tag", "v6.1.178", "v6.1.177")
                with self.assertRaises(ValueError):
                    verified_tag(self.repo, "v6.1.178", self.keyring)
                git(self.repo, "remote", "add", "origin", "https://invalid.example/other.git")
                with self.assertRaisesRegex(ValueError, "official linux-stable"):
                    verified_tag(self.repo, "v6.1.179", self.keyring, fetch=True)
                ids = self.feed / "cve/published/2026"
                ids.mkdir(parents=True)
                git(self.feed, "init", "-q")
                (ids / "CVE-2026-8888.dyad").write_text(f"0:0:6.1.177:{fix}\n")
                (ids / "CVE-2026-8888.sha1").write_text("a" * 40 + "\n")
                commit(self.feed, "feed")
                for i, (mode, channel, publish) in enumerate([("compare", "release", False), ("commits", "release", True),
                        ("commits", "trial", False), ("commits", "prerelease", True),
                        ("commits", "prerelease", True)]):
                    work = root / f"work{i}"
                    work.mkdir()
                    stable_only = i == 4
                    plan = dict(base, debian_collector=mode, prerelease_tag="v6.1.177")
                    client = Client(channel)
                    with patch("debian_collector.prepare", return_value=(target["source"], target["proof"])), \
                            patch("debian_collector.environment", return_value={}), \
                            patch.object(driver, "tool_env", return_value={"CC": "gcc"}), \
                            patch.object(driver.Baseline, "usable", return_value=False) as baseline, \
                            patch.object(driver, "trial_auto_candidate", return_value=None) as build:
                        collector = Collection(driver, client, plan, inputs, root, work, None)
                        summary = collector.run(None if stable_only else fixed, False)
                    self.assertEqual(summary["counts"]["missing"], 1)
                    self.assertEqual(summary["counts"]["passed"], 1, client.results)
                    self.assertEqual(build.call_count, int(i == 0))
                    self.assertEqual(baseline.call_count, int(i == 0))
                    self.assertEqual(bool(client.sent), publish)
                    if publish:
                        self.assertEqual(client.sent[0]["prerelease"], channel == "prerelease")
                        submitted = client.sent[0]["patches"][0]
                        self.assertEqual(submitted["fixed_release"] is None, stable_only)
                        self.assertEqual(submitted["debian_commit"]["fix"], fix)
                        self.assertNotIn("unrelated", submitted["content"])
                        self.assertIn("+ return 2;", submitted["content"])
