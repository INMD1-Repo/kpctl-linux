import tempfile
import unittest
from pathlib import Path

from debian_trials import Trials, fingerprint


class TrialsTest(unittest.TestCase):
    def test_fingerprint(self):
        env = {"proof": "a", "gcc": "gcc-12", "config": "x"}
        key = fingerprint(env, [b"a", b"b"])
        self.assertNotEqual(key, fingerprint(env, [b"b", b"a"]))
        for field in env:
            self.assertNotEqual(key, fingerprint(dict(env, **{field: "different"}), [b"a", b"b"]))

    def test_multiple_conflicts_and_cached_single(self):
        rows = [dict(candidate_id=c, content=c) for c in "abcd"]
        def build(patches):
            if {b"a", b"d"} <= set(patches):
                return "livepatch build failed\nconflict"
        with tempfile.TemporaryDirectory() as tmp:
            trials = Trials(Path(tmp), {}, build)
            stage, _, conflicts = trials.run(b"new", b"new", rows, [])
            self.assertEqual((stage, conflicts), ("cumulative", ["a", "d"]))
            hits = trials.hits
            trials.run(b"new", b"new", [], [])
            self.assertGreater(trials.hits, hits)

    def test_single_failure_does_not_poison_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            trials = Trials(Path(tmp), {}, lambda _: "disk full")
            for _ in range(2):
                self.assertEqual(trials.run(b"a", b"b", [], [])[0], "single")
            self.assertEqual(trials.attempts, 2)
