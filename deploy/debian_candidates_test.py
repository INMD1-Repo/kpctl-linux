import tempfile
import unittest
from pathlib import Path

from debian_candidates import classify, materialize, object_inputs, policy, prepare_units, unbuilt
from debian_history import History
from debian_history_test import commit, git


class CandidateTest(unittest.TestCase):
    def test_no_false_disabled_driver(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "off.c").touch()
            (tree / "on.c").touch()
            (tree / "on.o").touch()
            self.assertTrue(unbuilt(["off.c"], tree, set()))
            self.assertFalse(unbuilt(["off.c", "on.c"], tree, set()))
            self.assertFalse(unbuilt(["off.c", "x.h"], tree, set()))
            self.assertFalse(unbuilt(["added.c"], tree, set()))
            self.assertFalse(unbuilt(["off.c"], None, set()))
            (tree / ".on.o.cmd").write_text("deps := path/off.c\n")
            self.assertFalse(unbuilt(["off.c"], tree, object_inputs(tree)))

    def test_classify_all_units(self):
        code = "@@ -1 +1 @@ int x(void)\n-return 1;\n+return 2;\n"
        self.assertEqual(classify(["a/x.c"], [code])[0], "")
        self.assertEqual(classify(["a/x.c"], [code.replace("int x", "int __init x")])[0], "skip")
        self.assertEqual(classify(["a/x.c"], [code, code.replace("int x(void)", "struct data {")])[0], "trial")
        self.assertEqual(classify(["a/x.c"], [code.replace("return 2", "static int x = 2")])[0], "trial")
        self.assertEqual(classify(["a/x.S", "Kconfig"], [code])[0], "skip")
        self.assertEqual(classify(["a/x.c", "Kconfig"], [code])[0], "review")
        rows = {"a": dict(channel="release", reason="fixed"), "b": dict(channel="trial", reason="no-dsa")}
        self.assertEqual(policy(dict(cves=["a", "b"]), rows)[0], "trial")

    def test_delta_excludes_active_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "stable"
            repo.mkdir()
            git(repo, "init", "-q")
            file = repo / "net/x.c"
            file.parent.mkdir()
            file.write_text("base\n")
            base = commit(repo, "base")
            file.write_text("needed\n")
            dep = commit(repo, "dep")
            file.write_text("fix\n")
            fix = commit(repo, "fix")
            history = History(root / "db", repo)
            units, paths, diffs = prepare_units(history, dict(commits=[dep, fix]))
            active = [dict(content=diffs[0], candidate_id="a", debian_commit=dict(units=units[:1]))]
            data, touched, parents, required = materialize(history, base, units, diffs, active)
            self.assertIn(b"-needed", data)
            self.assertNotIn(b"-base", data)
            self.assertEqual((touched, parents, required), (paths, {"net/x.c": "a"}, ["a"]))
