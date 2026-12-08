"""Offline fixtures for archive verification, Git pinning, native compilation and dispatch."""
import base64
import datetime
import hashlib
import io
import importlib.util
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
sys.path.insert(0, str(DEPLOY))
import native_inputs as ni
spec = importlib.util.spec_from_file_location("native_builder", DEPLOY / "kpctl-native-builder.py")
nb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nb)

CASES = [("debian", "12", "bookworm-security", "6.1.0-57-amd64", "6.1.192-3"),
         ("debian", "13", "trixie-security", "6.12.118+deb13-amd64", "6.12.118-1")]


class NativeFixtures(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_ubuntu_job_rejected_before_native_build(self):
        from unittest.mock import Mock
        job = {"id": 7, "kernel": "6.8.0-85-generic", "version": 1, "started_at": "2026-11-28T00:00:00Z"}
        track = "native__debian__12__amd64__6.1.0-57-amd64__6.1.192-3__" + "a" * 40
        def request(path, payload):
            if path == "/api/builder/next":
                self.assertEqual(payload["native_track"], track)
                return {"job": job}
            return {"result": "ok"}

        client = Mock()
        client.request.side_effect = request
        with patch.object(nb, "compile_module") as compile_module, self.assertRaisesRegex(ValueError, "wrong distro"):
            nb.work_once(client, {"distro": "debian", "release": "12"}, {"proof": {"track": track}},
                         "debian", self.root / "build")
        compile_module.assert_not_called()
        results = [payload for (path, payload), _ in client.request.call_args_list if path.endswith("/result")]
        self.assertEqual([r["success"] for r in results], [False])

    def test_idle_poll_and_bounded_native_job_heartbeat(self):
        from unittest.mock import Mock
        client = Mock()
        client.request.return_value = None
        plan = {"distro": "debian", "release": "12", "jobs": 3}
        target = {"proof": {"track": "native-track"}}
        work = self.root / "build"
        nb.work_once(client, plan, target, "debian", work)
        path, idle = client.request.call_args.args
        self.assertEqual((path, idle["activity"]["phase"], idle["resources"]["jobs"]),
                         ("/api/builder/heartbeat", "idle", 3))
        self.assertGreater(idle["resources"]["disk_total"], 0)
        work.mkdir()
        monitor = nb.NativeMonitor(client, {"native_track": "native-track"}, 3, work)
        job = {"id": 7, "started_at": "2026-11-28T00:00:00Z", "version": 3}
        with monitor.running("building", "preparing", job), monitor.compiler(work, "compiling"):
            (work / "build.log").write_bytes(b"x"*monitor.limit + b"\xff" + "컴파일".encode())
            monitor.send()
            report = client.request.call_args.args[1]
            self.assertEqual(report["activity"]["job_started_at"], job["started_at"])
            self.assertTrue(report["job_log"].endswith("컴파일"))
            self.assertLessEqual(len(report["log"].encode()), monitor.limit)
            self.assertEqual(report["job_log"], report["log"])
            self.assertTrue(report["log_truncated"])
            (work / "cache").mkdir()
            (work / "cache/build.log").write_text("CC kernel/time/time.o")
            monitor.send()
            live = client.request.call_args.args[1]
            self.assertEqual(live["activity"]["phase"], "building")
            self.assertTrue(live["job_log"].endswith("CC kernel/time/time.o"))
            self.assertLessEqual(len(live["job_log"].encode()), monitor.limit)

    def test_activity_log_persists_across_timer_runs(self):
        from unittest.mock import Mock
        client = Mock()
        client.request.return_value = None
        history = self.root / "activity.log"
        plan = {"distro": "debian", "release": "12", "jobs": 2}
        target = {"proof": {"track": "native-track"}}
        for _ in range(3):  # three oneshot timer runs with nothing to do
            nb.work_once(client, plan, target, "debian", self.root / "build", history=history)
        idle = client.request.call_args.args[1]
        self.assertEqual(idle["activity"]["phase"], "idle")
        lines = idle["log"].splitlines()
        self.assertEqual(len(lines), 1, "consecutive identical idle results collapse")
        self.assertTrue(lines[0].endswith("[native-track] 대기 중인 빌드 작업·수집 요청 없음"))

        # A failing compile keeps its tail in the history; live output is shown only while compiling.
        work = self.root / "build"
        work.mkdir()
        monitor = nb.NativeMonitor(client, {"native_track": "native-track"}, 2, work, history)
        with self.assertRaises(ValueError), monitor.running("discovering", "후보 확인"), \
                monitor.compiler(work, "6.1.192-4 fs/x.c"):
            (work / "build.log").write_text("".join(f"line {i}\n" for i in range(100)) + "error: boom\n")
            monitor.send()
            live = client.request.call_args.args[1]
            self.assertIn("── 컴파일 출력 (진행 중) ──\nline 0", live["log"])
            self.assertEqual(live["job_log"], "")
            raise ValueError("compile failed")
        failed = client.request.call_args.args[1]
        self.assertEqual(failed["activity"]["phase"], "failed")
        self.assertNotIn("(진행 중)", failed["log"])
        self.assertIn("컴파일 실패", failed["log"])
        self.assertIn("error: boom", failed["log"])
        self.assertNotIn("line 0\n", failed["log"], "only the last compiler lines are kept")
        self.assertIn("오류: compile failed", failed["log"])

        # The next run still shows the earlier history, and the file stays bounded.
        import contextlib, io
        nb.work_once(client, plan, target, "debian", self.root / "build2", history=history)
        self.assertIn("error: boom", client.request.call_args.args[1]["log"])
        with contextlib.redirect_stderr(io.StringIO()):
            monitor.note("x" * 3000)
            for i in range(200):
                monitor.note(f"event {i} " + "y" * 2000)
        self.assertLessEqual(history.stat().st_size, 2 * nb.NativeMonitor.limit)
        self.assertGreater(history.stat().st_size, nb.NativeMonitor.limit, "compaction preserves truncated flag")
        self.assertRegex(history.read_text().splitlines()[0], r"^\d{4}/")
        monitor.send()
        report = client.request.call_args.args[1]
        self.assertTrue(report["log_truncated"])
        self.assertLessEqual(len(report["log"].encode()), nb.NativeMonitor.limit)
        self.assertRegex(report["log"].splitlines()[0], r"^\d{4}/", "heartbeat starts at a whole line")
        self.assertTrue(report["log"].endswith("y" * 2000 + "\n"))

    def test_activity_log_redacts_token_caps_huge_lines_and_summarizes_errors(self):
        import contextlib, io
        from unittest.mock import Mock
        client = Mock()
        client.token = "super-secret-builder-token-123456"
        client.request.return_value = None
        history = self.root / "activity.log"
        work = self.root / "build"
        work.mkdir()
        monitor = nb.NativeMonitor(client, {"native_track": "native-track"}, 2, work, history)

        # Multi-KiB compile failure summarizes the note instead of duplicating a 4000-char wall,
        # and redacts the builder token everywhere.
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(ValueError), monitor.running("discovering", "후보 확인"), \
                    monitor.compiler(work, "6.1.192-4 fs/x.c"):
                (work / "build.log").write_text("Authorization: Bearer super-secret-builder-token-123456\nerror: bad\n")
                raise ValueError("livepatch build failed\nfs/x.c:9: error: bad token super-secret-builder-token-123456\n" + "z" * 6000)
        failed = client.request.call_args.args[1]
        self.assertNotIn(client.token, failed["log"])
        self.assertNotIn(client.token, failed["activity"]["message"])
        self.assertNotIn(client.token, history.read_text())
        self.assertIn("[REDACTED]", failed["log"])
        self.assertIn("컴파일 실패 (0초): 6.1.192-4 fs/x.c: livepatch build failed: fs/x.c:9: error: bad token [REDACTED]", failed["log"])
        self.assertNotIn("z" * 500, failed["log"], "long compiler error body is not repeated inside note lines")

        # Single giant line with invalid UTF-8 bytes never wipes history or exceeds BuilderLogLimit.
        raw_giant = b"\xff\xfe" + ("한".encode() * (nb.NativeMonitor.limit // 3 + 100)) + b"\n"
        history.write_bytes(raw_giant)
        monitor.send()
        report = client.request.call_args.args[1]
        self.assertTrue(report["log"])
        self.assertLessEqual(len(report["log"].encode()), nb.NativeMonitor.limit)
        self.assertTrue(report["log_truncated"])

    def test_timer_collects_only_reproduced_review_then_builds_job(self):
        plan = dict(distro="debian", release="12", suite="bookworm", git="repo",
                    abi="6.1.0-50-amd64", version="6.1.176-1", revision="1"*40)
        track = "__".join(["native", "debian", "12", "amd64", plan["abi"], plan["version"], "a"*40])
        base = dict(track=track, revision=plan["revision"])
        fixed = dict(abi="6.1.0-57-amd64", version="6.1.192-3", revision="2"*40,
                     signer=next(iter(ni.KEYS["bookworm-security"])), source_sha256="3"*64, package_sha256="4"*64)
        rel = "fs/change.c"
        old, new = self.root/"old", self.root/"new"
        for tree, value in ((old, 1), (new, 2)):
            (tree/"fs").mkdir(parents=True)
            (tree/rel).write_text(f"int value = {value};\n")
        delta = nb.candidate(old, new, [rel])
        checksum = hashlib.sha256(delta.encode()).hexdigest()
        pin = dict(base=base, fixed=fixed, paths=[rel], cves=[], parent_candidate="", sha256=checksum,
                   candidate_id=fixed["revision"]+"/"+checksum, title="Reviewed change")
        for name, payload in (("base", plan), ("proof", base), ("worker", {"builder": "native"})):
            (self.root/name).write_text(json.dumps(payload))
        module = self.root/"fixture.ko"
        module.write_bytes(b"fixture")
        compiled, submitted, results, reports = [], [], [], []
        def prepare(selected, work, cache, fetch, source_only=False):
            self.assertTrue(fetch)
            if source_only:
                self.assertEqual(selected["suite"], "bookworm-security")
                return new, {k: fixed[k] for k in ("revision", "signer", "source_sha256", "package_sha256")}
            return dict(source=old, proof=base)
        def compile_module(plan, inputs, version, patches, work):
            self.assertEqual(patches, [delta.encode()])
            compiled.append(work.name)
            work.mkdir()
            (work / "build.log").write_text("compiler fixture log")
            (work / "cache").mkdir()
            (work / "cache/build.log").write_text("CC kernel/time/time.o")
            return "fixture", module
        def request(path, payload=None):
            if path.endswith("/heartbeat"):
                reports.append(payload)
                return
            if path.endswith("/next"):
                self.assertTrue(payload["can_collect_reviewed"])
                if not submitted:
                    return {"job": {}, "reviewed_candidates": [{"pin": pin}]}
                return {"job": dict(id=1, started_at="now", kernel=track, patch_ids=["p1"], version=1),
                        "patches": [dict(id="p1", filename="p1.patch", content=delta, size=len(delta), sha256=checksum)]}
            if path.endswith("/known"):
                return {}
            if path.endswith("/discovered"):
                submitted.append(payload)
                return {"added_patches": 1}
            self.assertEqual(path, "/api/builder/jobs/1/result")
            results.append(payload)
            return {"result": "ok"}
        args = ["driver", "work", "--plan", str(self.root/"base"), "--proof", str(self.root/"proof"),
                "--controller", str(self.root/"worker"), "--cache", str(self.root), "--work-dir", str(self.root), "--fetch"]
        fetch = self.root/"git"
        fetch.write_text('#!/bin/sh\n[ "$GIT_ALLOW_PROTOCOL" = https ] && '
                         '[ "$*" = "-C repo fetch --tags origin +refs/heads/*:refs/remotes/origin/*" ]\n')
        fetch.chmod(0o755)
        with patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}"), \
                patch.object(sys, "argv", args), patch.object(nb, "prepare", side_effect=prepare), \
                patch.object(nb, "git", return_value=ni.SALSA), patch.object(nb, "Controller") as client, \
                patch.object(nb, "compile_module", side_effect=compile_module) as build:
            client.return_value.request.side_effect = request
            with patch.dict(pin, sha256="0"*64), self.assertRaisesRegex(ValueError, "reviewed collection failed"):
                nb.main()
            self.assertEqual((compiled, submitted), ([], []))
            build.side_effect = ValueError("trial failed")
            with self.assertRaisesRegex(ValueError, "reviewed collection failed"):
                nb.main()
            self.assertEqual(submitted, [])
            build.side_effect = compile_module
            nb.main()
            nb.main()
        phases = [r["activity"]["phase"] for r in reports]
        for phase in ("discovering", "trial", "building", "failed", "idle"):
            self.assertIn(phase, phases)
        # Idle heartbeats carry the persistent activity log (like the Ubuntu builder's
        # process log), not a stale compiler tail; the full compiler log is in the result.
        history = reports[-1]["log"]
        self.assertEqual(history, (self.root / "activity.log").read_text())
        self.assertRegex(history.splitlines()[0], r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[" + track + r"\] ")
        for line in ("수집 실패: trial failed", "컴파일 완료", "후보 확인 완료",
                     "작업 1 v1: 모듈 fixture 제출 완료"):
            self.assertIn(line, history)
        self.assertNotIn("컴파일 출력 (진행 중)", history)
        self.assertIn("CC kernel/time/time.o", results[0]["log"])
        self.assertEqual(reports[-1]["activity"]["phase"], "idle")
        self.assertEqual(compiled, ["trial", "build"])
        self.assertEqual(submitted[0]["reviewed_base"], base)
        self.assertEqual(submitted[0]["patches"][0]["title"], pin["title"])
        self.assertEqual(results[0]["distribution_proof"], base)
        self.assertTrue(results[0]["success"])

    def test_auto_discover_and_collect(self):
        track = "native__debian__12__amd64__6.1.0-55-amd64__6.1.192-1__" + "a" * 40
        base = dict(track=track, revision="1" * 40, signer="05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0",
                    source_sha256="2" * 64, package_sha256="3" * 64)
        fixed_rev = "4" * 40
        fixed = dict(abi="6.1.0-56-amd64", version="6.1.192-2", revision=fixed_rev,
                     signer=base["signer"], source_sha256="5" * 64, package_sha256="6" * 64)
        plan = dict(distro="debian", release="12", suite="bookworm-security", abi="6.1.0-55-amd64",
                    version="6.1.192-1", revision=base["revision"], git="repo", keyring="key")
        old, new = self.root / "auto-old", self.root / "auto-new"
        for tree, bad_val, ok_val in ((old, "int a = 0;\n", "int b = 0;\n"), (new, "int a = 1;\n", "int b = 1;\n")):
            (tree / "fs").mkdir(parents=True)
            (tree / "fs/bad.c").write_text(bad_val)
            (tree / "fs/ok.c").write_text(ok_val)
        for name, payload in (("auto-base.json", plan), ("auto-proof.json", base), ("auto-worker.json", {"builder": "native"})):
            (self.root / name).write_text(json.dumps(payload))
        module = self.root / "auto.ko"
        module.write_bytes(b"fixture")
        tried_files, submitted, upstream_reports = [], [], []

        def fake_discover(suite_plan, cache, work, fetch, limit=4):
            if suite_plan["suite"] == "bookworm-security":
                return [dict(suite_plan, abi=fixed["abi"], version=fixed["version"], revision=fixed_rev)]
            return []

        def fake_prepare(selected, work, cache, fetch, source_only=False):
            if source_only:
                return new, {k: fixed[k] for k in ("revision", "signer", "source_sha256", "package_sha256")}
            return dict(source=old, proof=base)

        def fake_compile(plan, inputs, version, patches, work):
            text = patches[-1].decode()
            tried_files.append(text)
            if "fs/bad.c" in text:
                raise ValueError("struct changed")
            return "auto", module

        def fake_request(path, payload=None):
            if path.endswith("/heartbeat"):
                self.assertEqual(payload["environment"], "distribution")
                return
            if path.endswith("/next"):
                self.assertTrue(payload["can_auto_discover"])
                self.assertTrue(payload["can_check_upstream"])
                return {"job": {}, "auto_discover": True}
            if path.endswith("/upstream"):
                self.assertEqual(path, f"/api/builder/kernels/{track}/upstream")
                upstream_reports.append(payload)
                return {"result": "ok"}
            if path.endswith("/known"):
                return {"commits": [], "active_patches": []}
            if path.endswith("/discovered"):
                submitted.append(payload)
                return {"added_patches": 1, "job_id": 1}
            raise AssertionError(path)

        fetch = self.root / "git"
        fetch.write_text('#!/bin/sh\n[ "$GIT_ALLOW_PROTOCOL" = https ] && '
                         '[ "$*" = "-C repo fetch --tags origin +refs/heads/*:refs/remotes/origin/*" ]\n')
        fetch.chmod(0o755)
        args = ["driver", "work", "--plan", str(self.root / "auto-base.json"), "--proof", str(self.root / "auto-proof.json"),
                "--controller", str(self.root / "auto-worker.json"), "--cache", str(self.root), "--work-dir", str(self.root), "--fetch"]
        with patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}"), \
                patch.object(sys, "argv", args), \
                patch.object(nb, "discover", side_effect=fake_discover), \
                patch.object(nb, "prepare", side_effect=fake_prepare), \
                patch.object(nb, "git", return_value=ni.SALSA), \
                patch.object(nb, "Controller") as client, \
                patch.object(nb, "compile_module", side_effect=fake_compile):
            client.return_value.request.side_effect = fake_request
            nb.main()
        self.assertEqual(upstream_reports, [{"latest_tag": "debian/6.1.192-2"}])
        self.assertEqual(len(tried_files), 2)
        self.assertEqual(len(submitted), 1)
        self.assertTrue(submitted[0]["auto_pin"])
        self.assertEqual(submitted[0]["reviewed_base"], base)
        self.assertEqual(submitted[0]["patches"][0]["title"], "6.1.192-2 (fs/ok.c)")
        tried_state = json.loads((self.root / "auto-tried.json").read_text())
        self.assertEqual(len(tried_state), 1)
        self.assertIn("struct changed", next(iter(tried_state.values())))

    def _install_fake_git_fetch(self):
        fetch = self.root / "git"
        fetch.write_text('#!/bin/sh\n[ "$GIT_ALLOW_PROTOCOL" = https ] && '
                         '[ "$*" = "-C repo fetch --tags origin +refs/heads/*:refs/remotes/origin/*" ]\n')
        fetch.chmod(0o755)

    def test_auto_discover_reports_latest_when_already_up_to_date(self):
        from unittest.mock import Mock
        track = "native__debian__12__amd64__6.1.0-57-amd64__6.1.192-3__" + "a" * 40
        base = dict(track=track, revision="1" * 40, signer="05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0",
                    source_sha256="2" * 64, package_sha256="3" * 64)
        plan = dict(distro="debian", release="12", suite="bookworm-security", abi="6.1.0-57-amd64",
                    version="6.1.192-3", revision=base["revision"], git="repo", keyring="key")
        upstream_reports, submitted = [], []

        def fake_discover(suite_plan, cache, work, fetch):
            if suite_plan["suite"] == "bookworm-security":
                return [dict(suite_plan, abi="6.1.0-57-amd64", version="6.1.192-3", revision=base["revision"])]
            return [dict(suite_plan, abi="6.1.0-50-amd64", version="6.1.176-1", revision="9" * 40)]

        def fake_request(path, payload=None):
            if path == f"/api/builder/kernels/{track}/upstream":
                upstream_reports.append(payload)
                return {"result": "ok"}
            if path.endswith("/discovered"):
                submitted.append(payload)
            raise AssertionError(path)

        self._install_fake_git_fetch()
        client = Mock()
        client.request.side_effect = fake_request
        with patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}"), \
                patch.object(nb, "discover", side_effect=fake_discover), \
                patch.object(nb, "git", return_value=ni.SALSA), \
                patch.object(nb, "prepare") as prep, \
                patch.object(nb, "compile_module") as comp:
            found = nb.auto_discover_and_collect(client, plan, base, self.root, self.root)
        self.assertFalse(found)
        self.assertEqual(upstream_reports, [{"latest_tag": "debian/6.1.192-3"}])
        self.assertEqual(submitted, [])
        prep.assert_not_called()
        comp.assert_not_called()

    def test_work_check_upstream_encodes_tilde_without_building(self):
        track = "native__debian__12__amd64__6.1.0-55-amd64__6.1.192-1__" + "a" * 40
        base = dict(track=track, revision="1" * 40)
        plan = dict(distro="debian", release="12", suite="bookworm-security", abi="6.1.0-55-amd64",
                    version="6.1.192-1", revision=base["revision"], git="repo", keyring="key")
        for name, payload in (("up-base.json", plan), ("up-proof.json", base), ("up-worker.json", {"builder": "native"})):
            (self.root / name).write_text(json.dumps(payload))
        claims, upstream_reports, heartbeats = [], [], []

        def fake_discover(suite_plan, cache, work, fetch):
            if suite_plan["suite"] == "bookworm-security":
                return [dict(suite_plan, abi="6.1.0-57-amd64", version="6.1.192-3~deb12u1", revision="4" * 40)]
            return [dict(suite_plan, abi="6.1.0-50-amd64", version="6.1.176-1", revision="9" * 40)]

        def fake_request(path, payload=None):
            if path.endswith("/heartbeat"):
                heartbeats.append(payload)
                return
            if path.endswith("/next"):
                claims.append(payload)
                return {"job": {}, "check_upstream": True}
            if path == f"/api/builder/kernels/{track}/upstream":
                upstream_reports.append(payload)
                return {"result": "ok"}
            raise AssertionError(path)

        self._install_fake_git_fetch()
        args = ["driver", "work", "--plan", str(self.root / "up-base.json"), "--proof", str(self.root / "up-proof.json"),
                "--controller", str(self.root / "up-worker.json"), "--cache", str(self.root), "--work-dir", str(self.root), "--fetch"]
        with patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}"), \
                patch.object(sys, "argv", args), \
                patch.object(nb, "discover", side_effect=fake_discover), \
                patch.object(nb, "git", return_value=ni.SALSA), \
                patch.object(nb, "Controller") as client, \
                patch.object(nb, "prepare") as prep, \
                patch.object(nb, "compile_module") as comp:
            client.return_value.request.side_effect = fake_request
            nb.main()
        self.assertTrue(claims[0]["can_check_upstream"])
        self.assertEqual(upstream_reports, [{"latest_tag": "debian/6.1.192-3_deb12u1"}])
        prep.assert_not_called()
        comp.assert_not_called()
        history = (self.root / "activity.log").read_text()
        self.assertIn("최신 공식 서명 릴리스 확인 중", history)
        self.assertIn("최신 릴리스 확인 완료", history)

    def test_upstream_reporting_fails_closed_when_suite_fails(self):
        from unittest.mock import Mock
        track = "native__debian__12__amd64__6.1.0-55-amd64__6.1.192-1__" + "a" * 40
        base = dict(track=track, revision="1" * 40)
        plan = dict(distro="debian", release="12", suite="bookworm-security", abi="6.1.0-55-amd64",
                    version="6.1.192-1", revision=base["revision"], git="repo", keyring="key")

        def fake_discover_sync(suite_plan, cache, work, fetch):
            if suite_plan["suite"] == "bookworm-security":
                raise ValueError("signed Release expired")
            return [dict(suite_plan, abi="6.1.0-50-amd64", version="6.1.176-1", revision="9" * 40)]

        def fake_discover_gen(suite_plan, cache, work, fetch):
            if suite_plan["suite"] == "bookworm-security":
                raise ValueError("signed Release expired")
            yield dict(suite_plan, abi="6.1.0-50-amd64", version="6.1.176-1", revision="9" * 40)

        self._install_fake_git_fetch()
        for label, fake_discover in (("sync", fake_discover_sync), ("generator", fake_discover_gen)):
            with self.subTest(mode=label):
                client = Mock()
                with patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}"), \
                        patch.object(nb, "discover", side_effect=fake_discover), \
                        patch.object(nb, "git", return_value=ni.SALSA):
                    self.assertFalse(nb.check_upstream_release(client, plan, base, self.root, self.root))
                    self.assertFalse(nb.auto_discover_and_collect(client, plan, base, self.root, self.root))
                client.request.assert_not_called()

    def test_auto_discover_continues_when_upstream_returns_http_400(self):
        from unittest.mock import Mock
        track = "native__debian__12__amd64__6.1.0-55-amd64__6.1.192-1__" + "a" * 40
        base = dict(track=track, revision="1" * 40, signer="05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0",
                    source_sha256="2" * 64, package_sha256="3" * 64)
        fixed_rev = "4" * 40
        fixed = dict(abi="6.1.0-56-amd64", version="6.1.192-2", revision=fixed_rev,
                     signer=base["signer"], source_sha256="5" * 64, package_sha256="6" * 64)
        plan = dict(distro="debian", release="12", suite="bookworm-security", abi="6.1.0-55-amd64",
                    version="6.1.192-1", revision=base["revision"], git="repo", keyring="key")
        old, new = self.root / "compat-old", self.root / "compat-new"
        for tree, val in ((old, "int b = 0;\n"), (new, "int b = 1;\n")):
            (tree / "fs").mkdir(parents=True)
            (tree / "fs/ok.c").write_text(val)
        module = self.root / "compat.ko"
        module.write_bytes(b"fixture")
        submitted = []
        upstream_attempted = []

        def fake_discover(suite_plan, cache, work, fetch):
            if suite_plan["suite"] == "bookworm-security":
                return [dict(suite_plan, abi=fixed["abi"], version=fixed["version"], revision=fixed_rev)]
            return []

        def fake_prepare(selected, work, cache, fetch, source_only=False):
            if source_only:
                return new, {k: fixed[k] for k in ("revision", "signer", "source_sha256", "package_sha256")}
            return dict(source=old, proof=base)

        def fake_request(path, payload=None):
            if path.endswith("/upstream"):
                upstream_attempted.append(payload)
                raise urllib.error.HTTPError("https://controller" + path, 400, "Bad Request", {}, None)
            if path.endswith("/known"):
                return {"commits": [], "active_patches": []}
            if path.endswith("/discovered"):
                submitted.append(payload)
                return {"added_patches": 1, "job_id": 2}
            raise AssertionError(path)

        self._install_fake_git_fetch()
        client = Mock()
        client.request.side_effect = fake_request
        with patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}"), \
                patch.object(nb, "discover", side_effect=fake_discover), \
                patch.object(nb, "prepare", side_effect=fake_prepare), \
                patch.object(nb, "git", return_value=ni.SALSA), \
                patch.object(nb, "compile_module", return_value=("compat", module)):
            ok = nb.auto_discover_and_collect(client, plan, base, self.root, self.root)
        self.assertTrue(ok)
        self.assertEqual(upstream_attempted, [{"latest_tag": "debian/6.1.192-2"}])
        self.assertEqual(len(submitted), 1)
        self.assertEqual(submitted[0]["patches"][0]["title"], "6.1.192-2 (fs/ok.c)")


    def test_git_packaging_trials_and_job_transport(self):
        for d, r, suite, abi, version in CASES:
            with self.subTest(d=d, r=r):
                root = self.root / (d + r)
                root.mkdir()
                git = root / "git"
                ni.run("git", "init", "--quiet", git)
                origin = ni.SALSA
                ni.run("git", "-C", git, "remote", "add", "origin", origin)
                plan = dict(distro=d, release=r, suite=suite, abi=abi, version=version, git=git)
                tree = subprocess.check_output(["git", "-C", git, "mktree"], input=b"").decode().strip()
                rev = ni.git(plan, "-c", "user.name=fixture", "-c", "user.email=fixture@localhost", "commit-tree", tree, "-m", "synthetic package")
                plan["revision"] = rev
                branch = "debian/" + ni.DEBIAN[r][1] + "/" + suite
                tag = "debian/" + version
                ni.git(plan, "update-ref", "refs/remotes/origin/" + branch, rev)
                ni.git(plan, "update-ref", "refs/tags/" + tag, rev)
                ni.pin(plan, origin, branch, tag)
                with self.assertRaises(ValueError):
                    ni.pin({**plan, "revision": "0"*40}, origin, branch, tag)
                source = root / "source"
                fixed = root / "fixed"
                for path, value in [(source, "1"), (fixed, "2")]:
                    (path / "fs/x").mkdir(parents=True)
                    (path / "fs/x/main.c").write_text(f"int value(void) {{ return {value}; }}\n")
                p = nb.candidate(source, fixed, ["fs/x/main.c"])
                subprocess.run(["git", "apply", "--check", "-"], input=p.encode(), cwd=source, check=True)
                target = "__".join(["native", d, r, "amd64", abi, version, "1"*40])
                proof = {"track": target, "revision": rev}
                config = root / "config"
                config.write_text("CONFIG_LIVEPATCH=y\n")
                data = dict(source=source, config=config, proof=proof, debug=root/"vmlinux", reference=root/"ref.ko", symvers=root/"Module.symvers")
                bins = root / "bin"
                bins.mkdir()
                # Exercise the normal subprocess boundary without compiling or loading kernel code.
                tool = bins/"kpatch-build"
                tool.parent.mkdir(parents=True, exist_ok=True)
                tool.write_text('#!/usr/bin/env python3\nimport pathlib,sys,shutil\na=sys.argv\nif "-c" in a: shutil.copyfile(a[a.index("-c")+1],pathlib.Path(a[a.index("-s")+1])/".config")\nout=pathlib.Path(a[a.index("-o")+1]);out=out if "-n" not in a else out/(a[a.index("-n")+1]+".ko");out.write_bytes(b"fixture-module")\n')
                tool.chmod(0o755)
                verify = bins/"kpctl-builder"
                verify.write_text('#!/bin/sh\ntest "$1" = -verify-distribution-module && test -s "$4"\n')
                verify.chmod(0o755)
                result = {}
                class FixtureAPI:
                    def request(self, path, payload):
                        if path.endswith("/heartbeat"):
                            self_test.assertEqual(payload["native_track"], target)
                            self_test.assertEqual(payload["binary_sha256"], ni.digest(verify))
                            return
                        if path.endswith("/next"):
                            self_test.assertEqual(payload["native_track"], target)
                            return {"job":dict(id=7, kernel=target, version=1, patch_ids=["p1"], started_at="now"),
                                    "patches":[dict(id="p1", filename="p1.patch", content=p, size=len(p.encode()), sha256=hashlib.sha256(p.encode()).hexdigest())]}
                        self_test.assertEqual(path, "/api/builder/jobs/7/result")
                        result.update(payload)
                        return {"result": "ok"}
                self_test = self
                with patch.dict(os.environ, PATH=str(bins)+":"+os.environ["PATH"]), \
                        patch.object(nb, "tool_env", return_value=dict(os.environ)):
                    if r=="13":
                        with self.assertRaisesRegex(ValueError,"IBT"):
                            nb.work_once(FixtureAPI(),plan,data,"fixture",root/"build")
                        self.assertFalse(result)
                        continue
                    nb.work_once(FixtureAPI(), plan, data, "fixture", root/"build")
                self.assertTrue(result["success"])
                self.assertEqual(result["distribution_proof"], proof)

                # Drive the collection entry point against locally materialized signed-input
                # fixtures. Certificate verification are exercised separately below.
                fixed_rev = ni.git(plan, "-c", "user.name=fixture", "-c", "user.email=fixture@localhost",
                                   "commit-tree", tree, "-p", rev, "-m", "later package")
                version2 = version + "+deb" + r + "u1"
                next_plan = {**plan, "version":version2, "revision":fixed_rev}
                for file, body in [("base.json",plan),("fixed.json",next_plan),("worker.json",{"builder":"fixture"})]:
                    (root/file).write_text(json.dumps(body,default=str))
                receipt = dict(revision=fixed_rev, source_sha256="a"*64,package_sha256="b"*64,signer="fixture")
                def fake_prepare(selected, path, cache, fetch, source_only=False):
                    self.assertFalse(fetch)
                    return (fixed, receipt) if source_only else data
                class Collector:
                    def request(self, path, payload=None):
                        if path.endswith("/known"):
                            return {"commits":[], "active_patches":[]}
                        self_test.assertTrue(path.endswith("/"+target+"/discovered"))
                        added = payload["patches"][0]
                        self_test.assertEqual(added["content"], p)
                        self_test.assertEqual(added["commit"], fixed_rev)
                        self_test.assertEqual(added["fixed_release"]["source_sha256"], receipt["source_sha256"])
                        return {"added_patches":1}
                args = ["driver","collect","--plan",str(root/"base.json"),"--fixed",str(root/"fixed.json"),
                        "--cache",str(root),"--work-dir",str(root),"--controller",str(root/"worker.json"),
                        "--path","fs/x/main.c","--title","fixture"]
                with patch.object(nb,"prepare",side_effect=fake_prepare), patch.object(nb,"Controller",return_value=Collector()), \
                        patch.object(nb,"tool_env",return_value={**os.environ,"PATH":str(bins)+":"+os.environ["PATH"]}), \
                        patch.object(sys,"argv",args):
                    nb.main()

    @unittest.skipUnless(shutil.which("gpgv") and shutil.which("gpg"), "needs GnuPG")
    def test_signed_debian_index_chain_and_tampering(self):
        home = self.root/"gnupg"
        home.mkdir(mode=0o700)
        gpg = ["gpg","--homedir",home,"--batch","--pinentry-mode","loopback","--passphrase",""]
        ni.run(*gpg, "--quick-generate-key","fixture <archive@localhost>","ed25519","sign","1d")
        fpr = next(l.split(":")[9] for l in ni.run(*gpg,"--with-colons","--list-keys").splitlines() if l.startswith("fpr:"))
        keyring = self.root/"keyring.gpg"
        keyring.write_bytes(subprocess.check_output([*gpg,"--export"]))
        for suite in ("bookworm-security","trixie-security"):
            dist = self.root/"dists"/suite
            lines=[]
            for rel in ["main/binary-amd64/Packages.xz", "main/source/Sources.xz"]:
                p=dist/rel
                p.parent.mkdir(parents=True)
                p.write_bytes(lzma.compress(b"Package: linux\n"))
                lines.append(f" {ni.digest(p)} {p.stat().st_size} {rel}")
            content=dist/"Release"
            content.write_text(f"Origin: Debian\nCodename: {suite}\nValid-Until: Thu, 01 Jan 2099 00:00:00 UTC\nSHA256:\n"+"\n".join(lines)+"\n")
            ni.run(*gpg,"--output",dist/"InRelease","--clearsign",content)
            archive=ni.Archive(self.root,"",False)
            with patch.dict(ni.KEYS,{suite:{fpr}}):
                for attempt in ("ok","bad-index","expired","bad-release"):
                    work=self.root/(suite+attempt)
                    work.mkdir()
                    if attempt=="ok":
                        self.assertEqual(ni.signed_indices({"keyring":keyring},archive,suite,work)[0],fpr)
                    else:
                        if attempt=="bad-index": p.write_bytes(b"tampered")
                        elif attempt=="expired":
                            content.write_text(content.read_text().replace("2099", "2001"))
                            ni.run(*gpg, "--yes", "--output",dist/"InRelease","--clearsign",content)
                            with self.assertRaisesRegex(ValueError, "expired"):
                                ni.signed_indices({"keyring":keyring},archive,suite,work)
                            continue
                        else:
                            f=dist/"InRelease";f.write_bytes(f.read_bytes().replace(b"Origin: Debian",b"Origin: Mirror"))
                        with self.assertRaises((ValueError,subprocess.CalledProcessError)):
                            ni.signed_indices({"keyring":keyring},archive,suite,work)

    def test_reject_unsupported_targets(self):
        for i,(d,r,abi) in enumerate([("debian","11","6.1.0-57-amd64"),("debian","12","6.12.118+deb12-amd64"),
                                       ("debian","13","6.12.118+deb13-rt-amd64"),("other","12","6.1.0-57-amd64")]):
            with self.assertRaisesRegex(ValueError,"unsupported"):
                ni.prepare(dict(distro=d,release=r,abi=abi,version="1"),self.root/str(i),self.root)

    def test_native_installer_uses_only_distribution_packages(self):
        script = (DEPLOY / "install-agent.sh").read_text()
        block = script.split("else\n  # Native targets", 1)[1].split('\nfi\necho "■ 4.', 1)[0]
        block = block[block.index("\n") + 1:]
        for distro, package_tool in (("debian", "apt-get"),):
            with self.subTest(distro=distro):
                # Run the same commands as the installer without package or system access.
                stub = """
set -eu
compgen() { return 1; }
apt-get() { echo apt-get "$@"; }
kpatch() { return 0; }
"""
                got = subprocess.check_output(["bash", "-c", stub + block],
                                              env={"ID": distro, "K": "fixture", "PATH":"/usr/bin:/bin"}, text=True)
                self.assertEqual(len(got.splitlines()), 1)
                self.assertTrue(got.startswith(package_tool + " "))
                self.assertIn("binutils kmod mokutil", got)
                self.assertNotIn("ubuntu", got.lower())

    @unittest.skipUnless(shutil.which("bwrap"), "rootless installer namespace required")
    def test_full_native_install_and_cleanup_in_namespace(self):
        probe = subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
                                "--symlink", "usr/lib64", "/lib64", "--", "/usr/bin/true"], capture_output=True)
        if probe.returncode:
            self.skipTest("cannot create unprivileged mount/network namespace")
        for distro, release, suite, abi, _ in CASES:
            with self.subTest(distro=distro, release=release):
                root = self.root / (distro+release)
                for directory in ("etc/systemd/system", "run/systemd/system", "var/lib", "local/bin", "local/sbin",
                                  "sys/kernel/livepatch", "modules/"+abi, "tools", "bundle"):
                    (root/directory).mkdir(parents=True)
                (root/"etc/os-release").write_text(f"ID={distro}\nVERSION_ID={release}\n")
                (root/"etc/hosts").write_text("127.0.0.1 localhost\n")
                def stub(path, body):
                    path.write_text("#!/bin/sh\n"+body+"\n")
                    path.chmod(0o755)
                for name in ("systemctl", "apt-get", "mokutil", "apt-mark", "reboot", "modprobe", "kpatch"):
                    stub(root/"tools"/name, f'echo "{name} $*" >> /work/calls')
                stub(root/"tools/uname", f"echo {abi}")
                stub(root/"tools/systemd-detect-virt", "echo none")
                stub(root/"bundle/kpctl-agent", 'echo "agent $*" >> /work/calls; exit 7')
                shutil.copy(DEPLOY/"install-agent.sh", root/"bundle")
                shutil.copy(DEPLOY/"uninstall-agent.sh", root/"bundle")
                shutil.copy(DEPLOY/"systemd/kpctl-agent.service", root/"bundle")
                shutil.copy(DEPLOY.parent/"configs/reboot-hook.example.sh", root/"bundle")
                shutil.copy(DEPLOY/"kpctl-prepare-kernel.py", root/"bundle")
                shutil.copy(DEPLOY/"mirrors.list", root/"bundle")
                args = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--ro-bind", "/usr", "/usr",
                        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin",
                        "--symlink", "usr/sbin", "/sbin", "--dev", "/dev", "--proc", "/proc",
                        "--bind", str(root/"etc"), "/etc", "--bind", str(root/"var"), "/var", "--bind", str(root/"local"), "/usr/local",
                        "--ro-bind", str(root/"sys"), "/sys", "--ro-bind", str(root/"run"), "/run",
                        "--ro-bind", str(root/"modules"), "/usr/lib/modules", "--bind", str(root), "/work",
                        "--setenv", "PATH", "/work/tools:/usr/bin:/usr/sbin", "--"]
                install = [*args, "bash", "/work/bundle/install-agent.sh", "https://localhost", "test-fixture"]
                self.assertEqual(subprocess.run(install, capture_output=True).returncode, 7)
                self.assertEqual((root/"calls").read_text().splitlines(), ["agent -identify"])
                stub(root/"bundle/kpctl-agent", 'echo "agent $*" >> /work/calls')
                subprocess.run(install, check=True, stdout=subprocess.DEVNULL)
                self.assertTrue((root/"local/bin/kpctl-agent").is_file())
                self.assertTrue((root/"etc/systemd/system/kpctl-agent.service").is_file())
                hook = root/"etc/kpctl/reboot-hook.sh"
                helper = root/"local/sbin/kpctl-prepare-kernel"
                mirrors = root/"etc/kpctl/mirrors.list"
                config = json.loads((root/"etc/kpctl/agent.json").read_text())
                if release == "12":
                    self.assertEqual(config["reboot_hook"], "/etc/kpctl/reboot-hook.sh")
                    self.assertTrue(hook.is_file())
                    self.assertTrue(helper.is_file())
                    self.assertTrue(mirrors.is_file())
                else:
                    self.assertNotIn("reboot_hook", config)
                    self.assertFalse(hook.exists())
                    self.assertFalse(helper.exists())
                    self.assertFalse(mirrors.exists())
                self.assertFalse((root/"etc/apt").exists())
                subprocess.run([*args, "bash", "/work/bundle/uninstall-agent.sh"], check=True, stdout=subprocess.DEVNULL)
                self.assertFalse((root/"local/bin/kpctl-agent").exists())
                self.assertFalse(helper.exists())
                self.assertFalse(mirrors.exists())
                self.assertEqual(hook.exists(), release == "12")
                calls = (root/"calls").read_text()
                self.assertIn("agent -identify", calls)
                self.assertIn("systemctl enable kpctl-agent", calls)
                self.assertIn("systemctl disable --now kpctl-agent", calls)
                self.assertIn("apt-get install", calls)
                for forbidden in ("apt-mark", "reboot", "modprobe", "canonical", "kpatch.service"):
                    self.assertNotIn(forbidden, calls)

    def test_complete_source_additions_and_removals(self):
        a, b = self.root/"old", self.root/"new"
        for root in (a,b):
            (root/"fs").mkdir(parents=True)
        (a/"fs/retired.h").write_text("#define X 1\n")
        (b/"fs/fixed.h").write_text("#define X 2\n")
        delta = nb.candidate(a,b,["fs/fixed.h","fs/retired.h"])
        subprocess.run(["git","apply","--check","-"],cwd=a,input=delta.encode(),check=True)
        with self.assertRaisesRegex(ValueError, "complete edits"):
            nb.bounded_directories(a,[delta.encode()],["fs"])
        (a/"fs/link.h").symlink_to("retired.h")
        with self.assertRaisesRegex(ValueError, "through a link"):
            nb.candidate(a,b,["fs/link.h"])

    def test_signed_configuration_preserves_security_options(self):
        official = ['CONFIG_CC_VERSION_TEXT="gcc-12 (Debian fixture)"', 'CONFIG_SYSTEM_TRUSTED_KEYS="certs/vendor.pem"']
        conf = self.root / "config"
        conf.write_text("\n".join(official).replace("gcc-12 ", "gcc "))
        nb.verify_build_config(official, conf)
        conf.write_text("\n".join(official).replace("certs/vendor.pem", ""))
        with self.assertRaisesRegex(ValueError, "CONFIG_SYSTEM_TRUSTED_KEYS"):
            nb.verify_build_config(official, conf)


    def test_bounded_build_covers_all_translation_units(self):
        old, new = self.root / "old", self.root / "new"
        for tree, n in ((old, 1), (new, 2)):
            (tree/"fs/proc").mkdir(parents=True)
            (tree/"fs/proc/x.c").write_text(f"int x = {n};\n")
        delta = nb.candidate(old, new, ["fs/proc/x.c"]).encode()
        self.assertEqual(nb.bounded_directories(old, [delta], ["fs/proc"]), {"fs/proc"})
        with self.assertRaisesRegex(ValueError, "exactly"):
            nb.bounded_directories(old, [delta], ["kernel"])
        with self.assertRaisesRegex(ValueError, "complete edits"):
            nb.bounded_directories(old, [delta.replace(b"diff --git a/fs/proc/x.c", b"diff --git a/kernel/y.c")], ["fs/proc"])
        (old/"fs/other.c").write_text('#include "proc/x.c"\n')
        with self.assertRaisesRegex(ValueError, "also included"):
            nb.bounded_directories(old, [delta], ["fs/proc"])

    def test_incremental_candidate_pin_binds_parent_and_signed_paths(self):
        root=self.root
        versions=["6.1.192-1","6.1.192-2","6.1.192-3"]
        receipts=[]
        plans=[]
        for index, version in enumerate(versions):
            source=root/str(index)/"fs"
            source.mkdir(parents=True)
            (source/"x.c").write_text(f"int example = {index};\n")
            (source/"side.c").write_text("int other;\n")
            plan=dict(distro="debian",release="12",suite="bookworm-security",git="offline",abi=f"6.1.0-{55+index}-amd64",
                      version=version, revision=str(index+1)*40)
            plans.append(plan)
            (root/(str(index)+".json")).write_text(json.dumps(plan))
            receipts.append(dict(source_sha256=str(index+3)*64,package_sha256=str(index+5)*64,signer="fixture",revision=plan["revision"]))
        base=dict(receipts[0], track="native__debian__12__amd64__6.1.0-55-amd64__6.1.192-1__"+"1"*40)
        def prepare(plan,work,cache,fetch,source_only=False):
            idx=plans.index(plan)
            return (root/str(idx),receipts[idx]) if source_only else dict(source=root/str(idx),proof=base)
        def command(action,fixed,extra=()):
            argv=["driver",action,"--plan",str(root/"0.json"),"--fixed",str(root/f"{fixed}.json"),"--cache",str(root),
                  "--work-dir",str(root),"--path","fs/x.c",*extra]
            with patch.object(nb,"prepare",side_effect=prepare),patch.object(nb,"git",return_value=""),patch.object(sys,"argv",argv),patch("sys.stdout",new_callable=io.StringIO) as output:
                nb.main()
                return output.getvalue()
        first=command("candidate",1)
        first_pin=json.loads(command("candidate-proof",1))
        parent=root/"parent.json"
        parent.write_text(json.dumps(first_pin))
        flags=["--previous",str(root/"1.json"),"--parent-pin",str(parent)]
        second=command("candidate",2,flags)
        second_pin=json.loads(command("candidate-proof",2,flags))
        self.assertEqual(second_pin["parent_candidate"], first_pin["candidate_id"])
        self.assertEqual(second_pin["sha256"], hashlib.sha256(second.encode()).hexdigest())
        for diff in (first,second):
            subprocess.run(["git","apply","-"],input=diff.encode(),cwd=root/"0",check=True)
        self.assertEqual((root/"0/fs/x.c").read_bytes(), (root/"2/fs/x.c").read_bytes())
        self.assertEqual((root/"0/fs/side.c").read_bytes(),b"int other;\n")
        parent.write_text(json.dumps(dict(first_pin, paths=["fs/side.c"])))
        with self.assertRaisesRegex(ValueError,"paths"):
            command("candidate-proof",2,flags)

    def test_cache_recovery_requires_verified_replacement(self):
        source=self.root/"official"
        cache=self.root/"cache"
        source.mkdir()
        cache.mkdir()
        (cache/"signed").write_bytes(b"expired")
        (source/"signed").write_bytes(b"bad signature")
        def verify(path):
            ni.require(path.read_bytes()==b"verified","invalid signature")
            return "verified"
        with self.assertRaisesRegex(ValueError,"--fetch"):
            ni.Archive(cache,source.as_uri(),False).authenticated("signed",verify)
        archive=ni.Archive(cache,source.as_uri(),True)
        with self.assertRaisesRegex(ValueError,"signature"):
            archive.authenticated("signed",verify)
        self.assertEqual((cache/"signed").read_bytes(),b"expired")
        (source/"new").write_bytes(b"invalid")
        with self.assertRaisesRegex(ValueError, "fresh archive input rejected"):
            archive.authenticated("new", verify)
        self.assertFalse((cache/"new").exists())
        (source/"signed").write_bytes(b"verified")
        path,result=archive.authenticated("signed",verify)
        self.assertEqual((path.read_bytes(),result),(b"verified","verified"))

    def test_changes_lists_every_reviewable_path(self):
        base, fixed = self.root / "old", self.root / "new"
        for d in (base, fixed):
            (d/"fs").mkdir(parents=True)
            (d/"fs/a.c").write_text("same")
        (base/"fs/old.h").write_text("old")
        (fixed/"fs/new.h").write_text("new")
        (fixed/"fs/a.c").write_text("diff")
        self.assertEqual([(k,str(p)) for k,p in nb.changed_sources(base,fixed)],
                         [("modified","fs/a.c"),("added","fs/new.h"),("removed","fs/old.h")])
