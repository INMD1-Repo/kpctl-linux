import subprocess
import tempfile
import unittest
from pathlib import Path

from debian_history import History, patch_message, stable_tag


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, "-c", "user.name=test",
                                    "-c", "user.email=test@example.org", *args], text=True).strip()


def commit(root, subject):
    git(root, "add", "-A")
    git(root, "commit", "-qm", subject)
    return git(root, "rev-parse", "HEAD")


class HistoryTest(unittest.TestCase):
    def test_origin_and_version(self):
        sha = "a" * 40
        self.assertEqual(stable_tag("6.1.177-1~deb12u1"), "v6.1.177")
        for origin in ["commit:" + sha, "upstream, https://git.kernel.org/linus/" + sha,
                       "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=" + sha]:
            self.assertIn("(cherry picked from commit " + sha + ")", patch_message("p", ("Origin: " + origin).encode()))
        self.assertIn("backported", patch_message("p", ("Origin: backport, commit:" + sha).encode()))
        self.assertNotIn("from commit", patch_message("p", ("Fixes: " + sha + "\n---\nOrigin: commit:" + sha).encode()))

    def test_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "stable"
            orig = root / "orig"
            src = root / "src"
            for d in [upstream, orig, src]:
                d.mkdir()
                (d / "x.c").write_text("old\n")
            git(upstream, "init", "-q")
            (upstream / "nonfree").write_text("removed")
            tag = dict(stable_sha=commit(upstream, "stable"), stable_tag="v6.1.177")
            patches = src / "debian/patches"
            patches.mkdir(parents=True)
            (src / ".pc").mkdir()
            (src / ".pc/applied-patches").write_text("one\ntwo\n")
            (patches / "series").write_text("# comment\none -p1\ntwo\n")
            for name, old, new in [("one", "old", "mid"), ("two", "mid", "new")]:
                (patches / name).write_text(f"--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-{old}\n+{new}\n")
            hist = History(root / "db", upstream)
            with self.assertRaisesRegex(ValueError, "differs"):
                hist.reconstruct("6.1.177-1", tag, orig, src)
            self.assertEqual(hist.git("tag"), "")
            (src / "x.c").write_text("new\n")
            first = hist.reconstruct("6.1.177-1", tag, orig, src)
            self.assertEqual(hist.reconstruct("6.1.177-1", tag, orig, src), first)
            self.assertEqual(hist.git("show", first["ref"]+"^:x.c"), "mid")
            (orig / "x.c").write_text("changed\n")
            with self.assertRaisesRegex(ValueError, "DFSG"):
                hist.reconstruct("6.1.177-1", tag, orig, src)
