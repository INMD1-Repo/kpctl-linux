#!/usr/bin/env python3
"""Release-specific, unprivileged builder for Debian AMD64."""
import argparse
import base64
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import difflib
import filecmp
from functools import cmp_to_key
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

from native_inputs import digest, discover, DEBIAN, KEYS, SALSA, NoRedirect, public_module_cert, git, native_environment, prepare, require, run


def require_build_target(plan):
    require(plan["distro"] == "debian" and plan["release"] in DEBIAN, "unsupported distribution or release")
    require((plan["distro"], plan["release"]) != ("debian", "13"),
            "Debian 13 stock: identification and source research only (IBT=y, no CONFIG_KLP_BUILD). Install the official trixie-security linux-image-amd64 update and schedule a reboot.")


def candidate(base, fixed, paths):
    """All selected changes from two post-patch package trees, with normal Git -p1 paths."""
    rows = []
    for rel in sorted(set(paths)):
        require(re.fullmatch(r"(?:[\w-]+/)+[\w.-]+\.[chS]", rel) and ".." not in rel.split("/"),
                "select relative kernel C, header or assembly files")
        require(not rel.startswith("arch/") or rel.startswith("arch/x86/"), "change targets a different architecture")
        files = []
        labels = []
        modes = []
        for tree, prefix in ((base, "a/"), (fixed, "b/")):
            p = tree / rel
            require(p.resolve() == tree.resolve() / rel, f"source path resolves through a link: {rel}")
            if not p.exists():
                files.append([])
                labels.append("/dev/null")
                modes.append(None)
                continue
            require(p.is_file(), f"expected source file: {rel}")
            data = p.read_text()
            require(not data or data.endswith("\n"), f"missing final newline: {rel}")
            files.append(data.splitlines(keepends=True))
            labels.append(prefix + rel)
            modes.append("100755" if p.stat().st_mode & 0o111 else "100644")
        delta = list(difflib.unified_diff(*files, fromfile=labels[0], tofile=labels[1]))
        require(delta, f"no source changes: {rel}")
        rows.append(f"diff --git a/{rel} b/{rel}\n")
        if modes[0] is None:
            rows.append(f"new file mode {modes[1]}\n")
        elif modes[1] is None:
            rows.append(f"deleted file mode {modes[0]}\n")
        else:
            require(modes[0] == modes[1], f"source mode changed: {rel}")
        rows.extend(delta)
    return "".join(rows)


def changed_sources(base, fixed):
    """List package-tree changes, including paths needing manual review."""
    def paths(tree):
        found = set()
        for root, dirs, files in os.walk(tree):
            dirs[:] = [d for d in dirs if d not in (".pc", ".git", "debian") and not (Path(root)/d).is_symlink()]
            if Path(root) == tree / "arch":
                dirs[:] = [d for d in dirs if d == "x86"]
            for name in files:
                p = Path(root) / name
                relevant = p.suffix in (".c", ".h", ".S") or name.startswith(("Kconfig", "Makefile")) or name == "Kbuild"
                if relevant and not p.is_symlink():
                    found.add(p.relative_to(tree))
        return found
    old, new = paths(base), paths(fixed)
    for p in sorted(old | new):
        if p not in old:
            yield "added", p
        elif p not in new:
            yield "removed", p
        elif not filecmp.cmp(base/p, fixed/p, shallow=False):
            yield "modified", p


def tool_env(plan, inputs):
    native_environment(plan)
    config = inputs["config"].read_text()
    expected = re.search(r'^CONFIG_CC_VERSION_TEXT="([^"]+)"$', config, re.M)
    require(expected, "compiler identity missing from official config")
    version = expected[1]
    compiler = version.split()[0]
    require(re.fullmatch(r"[\w.-]+", compiler) and run(compiler, "--version").splitlines()[0] == version, "matching compiler required: " + version)
    # kpatch-build uses gcc to check the kernel's compiler. The native environment
    # must supply the corresponding default gcc as well as any versioned alias.
    require(run("gcc", "--version").splitlines()[0].partition(" ")[2] == version.partition(" ")[2], "default gcc differs from target compiler build")
    return {**os.environ, "LC_ALL": "C", "MAKEFLAGS": "KERNELRELEASE=" + plan["abi"], "CC": compiler}


def verify_build_config(expected, actual):
    def options(lines):
        result = {}
        for line in lines:
            if line.startswith("CONFIG_") and "=" in line:
                name, value = line.split("=", 1)
                # Debian invokes the same compiler under gcc and gcc-N. The
                # vendor, build/revision and all codegen options still match.
                if name == "CONFIG_CC_VERSION_TEXT":
                    value = value.partition(" ")[2]
                result[name] = value
        return result
    original, built = options(expected), options(actual.read_text().splitlines())
    changed = sorted(k for k in original.keys() | built.keys() if original.get(k) != built.get(k))
    require(not changed, "effective Kconfig differs from signed build: " + ", ".join(changed[:12]))


def bounded_directories(source, patches, directories):
    # A directory target cannot account for a header edit or for a .c file
    # included as a fragment by a translation unit in another directory.
    files = set()
    for data in patches:
        lines = data.decode().splitlines()
        old = [line[6:] for line in lines if line.startswith("--- a/")]
        new = [line[6:] for line in lines if line.startswith("+++ b/")]
        headers = [line for line in lines if line.startswith("diff --git ")]
        require(old and old == new and headers == [f"diff --git a/{p} b/{p}" for p in old]
                and not any(line.startswith(("rename ", "copy ", "new file ", "deleted file ",
                                             "GIT binary patch", "--- /dev/null", "+++ /dev/null")) for line in lines),
                "bounded builds require complete edits to existing C files")
        for path in old:
            file = source / path
            require(re.fullmatch(r"(?:[\w-]+/)+[\w.-]+\.c", path)
                    and file.resolve() == source.resolve() / path and file.is_file(), "invalid bounded source path")
            files.add(Path(path))
    touched = {str(path.parent) for path in files}
    require(isinstance(directories, list) and set(directories) == touched, "build_dirs must cover exactly the changed C files")
    names = b"|".join(re.escape(os.fsencode(file.name)) for file in files)
    include = re.compile(rb'^\s*#\s*include\s*[<"](?:[^>"\n]*/)?(?:' + names + rb')[>"]', re.M)
    for root, dirs, entries in os.walk(source):
        dirs[:] = [d for d in dirs if d not in (".git", ".pc", "debian")]
        for entry in entries:
            p = Path(root, entry)
            if p.suffix in (".c", ".h", ".S", ".inc") and not p.is_symlink() and include.search(p.read_bytes()):
                raise ValueError(f"changed C file is also included by {p.relative_to(source)}; use a full build")
    return touched


def compile_module(plan, inputs, version, patches, work, *, origin=None, baseline_only=False):
    """Run kpatch-build in a private copy of the verified source.

    origin is an already compiled, unpatched copy of inputs["source"] (see Baseline); kbuild
    then only rebuilds what the patches change. baseline_only builds that copy: kpatch-build
    stops after the original kernel, before any patch is applied or a module is emitted.
    """
    require_build_target(plan)
    env = tool_env(plan, inputs)
    work.mkdir()
    out = work / "output"
    out.mkdir()
    # A private kpatch cache keeps each trial's temporary objects and log apart.
    env["HOME"] = str(work)
    env["CACHEDIR"] = str(work / "cache")
    env["KPATCH_CACHE_DIR"] = str(work / "cache")
    source = work / "source"
    # -a keeps timestamps, so a compiled origin stays up to date for make.
    subprocess.run(["cp", "-a", "--reflink=auto", origin or inputs["source"], source], check=True)
    track = inputs["proof"]["track"]
    name = "kpctl_" + hashlib.sha256(track.encode()).hexdigest()[:24] + (f"_pre{-version}" if version < 0 else f"_v{version}")
    jobs = plan.get("jobs", 2)
    require(type(jobs) is int and 1 <= jobs <= 256, "invalid CPU budget")
    module = out / (name + ".ko")
    config = inputs["config"].read_text().splitlines()
    dirs = plan.get("build_dirs", [])
    require(not baseline_only or not (dirs or patches), "a baseline build takes no patch or bounded target")
    vendor_certificate = None
    args = ["kpatch-build", "-j", str(jobs), "-s", source, "-a", plan["abi"], "-c", inputs["config"], "-v", inputs["debug"], "-n", name, "-o", out]
    if not dirs and plan["distro"] == "debian" and 'CONFIG_MODULE_SIG_KEY="output/signing_key.pem"' in config:
        # vmlinux's certs target reads this public certificate. No private
        # key, modules_install, signing bypass or boot image is needed.
        vendor_certificate = source / "output/signing_key.pem"
        public_module_cert(inputs["debug"], vendor_certificate)
    if dirs:
        touched = bounded_directories(source, patches, dirs)
        shutil.copyfile(inputs["symvers"], source / "Module.symvers")
        args.extend(["-t", "modules_prepare"])
        for directory in sorted(touched):
            args.extend(["-t", directory + "/"])
    for i, data in enumerate(patches):
        file = work / f"input-{i}.patch"
        file.write_bytes(data)
        args.append(file)
    # Always explicit: an inherited value must never turn a trial into a baseline-only run.
    env["KPCTL_BASELINE_ONLY"] = "1" if baseline_only else "0"
    with (work / "build.log").open("wb") as log:
        completed = subprocess.run(args, cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT)
    if completed.returncode:
        tails = []
        for path in [work / "build.log", work / "cache/build.log"]:
            if path.is_file():
                with path.open("rb") as log:
                    problems = []
                    for line in log:
                        if re.search(rb"(?:fatal error:|error:|ERROR:|No rule to make target)", line):
                            problems.append(line[:1024].decode(errors="replace").strip())
                            if len(problems) == 6:
                                break
                    tails.extend(problems)
                    log.seek(max(0, path.stat().st_size - 8192))
                    tails.append(log.read().decode(errors="replace"))
        raise ValueError(("baseline build failed" if baseline_only else "livepatch build failed") + "\n" + "\n".join(tails))
    verify_build_config(config, source/".config")
    if vendor_certificate:
        der = subprocess.check_output(["openssl", "x509", "-in", vendor_certificate, "-outform", "DER"])
        require((source/"certs/signing_key.x509").read_bytes() == der, "baseline used a different module signing certificate")
    if baseline_only:
        # An older kpatch-build without the reviewed fix would have rejected the empty patch list.
        require(b"kpctl baseline build complete" in (work / "build.log").read_bytes(), "kpatch-build did not stop after the original kernel")
        return name, None
    subprocess.run(["kpctl-builder", "-verify-distribution-module", track, str(version), module, inputs["config"], inputs["symvers"], inputs["reference"]], env=env, check=True)
    return name, module


def kpatch_supports_baseline():
    """True when the installed kpatch-build carries deploy/kpatch-fixes/0003-baseline-cache.patch."""
    tool = shutil.which("kpatch-build")
    try:
        return bool(tool) and b"KPCTL_BASELINE_ONLY" in Path(tool).read_bytes()
    except OSError:
        return False


class Baseline:
    """Unpatched kpatch-build tree shared by the candidate trials of one collection run.

    kpatch-build compiles the whole original kernel (vmlinux and every module, ~35 minutes on
    Debian 12) before it applies a patch, and that part is identical for every candidate on
    the same signed base. It is built once here, without any patch, and then only read: each
    trial compiles in a fresh copy placed at the very path the baseline was built at, so make
    finds an up-to-date tree and recompiles only what the candidate changes. A trial can never
    alter the baseline, and any problem falls back to the previous full build per candidate.
    """
    reserve = 4 << 30  # free space kept beyond a full copy when the file system cannot reflink

    def __init__(self, root, monitor=None):
        self.root, self.monitor = root, monitor
        self.ready = None  # None: not built yet, True: in use, False: unavailable for this run
        self.proof = None
        self.size = 0
        self.reflink = False

    @property
    def tree(self):
        return self.root / "tree"

    @property
    def build(self):
        return self.root / "build"

    def usable(self, plan, inputs):
        if self.ready is None:
            self.ready = self._prepare(plan, inputs)
        return bool(self.ready) and inputs["proof"] == self.proof and self._room()

    def _prepare(self, plan, inputs):
        if plan.get("build_dirs"):
            return False  # bounded builds already compile only the touched directories
        if not kpatch_supports_baseline():
            say(self.monitor, "[baseline] 설치된 kpatch-build 에 기준 빌드 기능이 없어 후보마다 전체 빌드합니다 (setup-native-builder.sh 로 kpatch 재설치)")
            return False
        try:
            self.root.mkdir()
            with self.monitor.compiler(self.build, "기준 커널 (패치 없음, 시험 빌드 공용)") if self.monitor else nullcontext():
                compile_module(plan, inputs, 0, [], self.build, baseline_only=True)
            os.rename(self.build / "source", self.tree)
            shutil.rmtree(self.build)
            self.size = int(run("du", "-s", "--block-size=1", str(self.tree)).split()[0])
            probe = self.root / "reflink-probe"
            self.reflink = subprocess.run(["cp", "--reflink=always", self.tree / "Makefile", probe],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
            probe.unlink(missing_ok=True)
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            say(self.monitor, f"[baseline] 기준 커널 빌드 실패 — 후보마다 전체 빌드로 계속: {short_error(err)}")
            shutil.rmtree(self.root, ignore_errors=True)
            return False
        self.proof = inputs["proof"]
        say(self.monitor, f"[baseline] 기준 커널 준비 완료 ({self.size / (1 << 30):.1f} GiB, "
                          f"{'reflink 복사' if self.reflink else '전체 복사'}) — 이후 시험 빌드는 바뀐 파일만 다시 컴파일")
        return True

    def _room(self):
        if self.reflink:
            return True
        free = shutil.disk_usage(self.root).free
        if free >= self.size + self.reserve:
            return True
        say(self.monitor, f"[baseline] 디스크 여유 {free >> 30} GiB 로 기준 트리 복사 불가 — 기준 트리를 지우고 전체 빌드로 계속")
        self.drop()
        return False

    def drop(self):
        self.ready = False
        shutil.rmtree(self.root, ignore_errors=True)


def compile_trial(plan, inputs, patches, work, message, monitor=None, baseline=None):
    """Trial-compile one candidate; the work tree is removed afterwards so trials do not pile up."""
    origin = None
    if baseline is not None and baseline.usable(plan, inputs):
        origin, work = baseline.tree, baseline.build
        shutil.rmtree(work, ignore_errors=True)
    try:
        with monitor.compiler(work, message) if monitor else nullcontext():
            compile_module(plan, inputs, 1, patches, work, origin=origin)
    finally:
        shutil.rmtree(work, ignore_errors=True)


class Controller:
    def __init__(self, config):
        self.url = config["controller_url"].rstrip("/")
        require(self.url.startswith("https://"), "builder controller requires HTTPS")
        self.token = Path(config["token_file"]).read_text().strip()
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=config.get("ca_file"))))

    def request(self, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(self.url + path, data=data, headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        with self.opener.open(req, timeout=8 if path == "/api/builder/heartbeat" else 180) as resp:
            return json.load(resp) if resp.status != 204 else None


def assigned_patches(task):
    job = task["job"]
    supplied = task["patches"]
    require([p["id"] for p in supplied] == job["patch_ids"] and supplied, "invalid cumulative patch order")
    result = []
    for p in supplied:
        data = p["content"].encode()
        require(p["filename"] == p["id"] + ".patch" and p["size"] == len(data) and p["sha256"] == hashlib.sha256(data).hexdigest(), "corrupt task patch")
        result.append(data)
    return result


def tail_lines(text, count):
    return "\n".join(text.rstrip("\n").splitlines()[-count:])


def short_error(err, limit=300):
    """Compact one-line error summary so multi-KiB compiler tails are not duplicated in activity notes."""
    lines = [" ".join(line.split()) for line in str(err).splitlines()]
    lines = [line for line in lines if line]
    if not lines:
        return ""
    if lines[0] in ("livepatch build failed", "baseline build failed") and len(lines) > 1:
        summary = f"{lines[0]}: {lines[1]}"
    else:
        summary = lines[0]
    return summary[:limit]


def _utf8_tail(data, limit, drop_partial_line=False):
    """Return a valid UTF-8 string whose encoded length never exceeds limit bytes."""
    if len(data) > limit:
        data = data[-limit:]
        drop_partial_line = True
    if drop_partial_line:
        nl = data.find(b"\n")
        if 0 <= nl < len(data) - 1:
            data = data[nl + 1:]
    # Drop any leading UTF-8 continuation bytes left after a raw byte slice.
    i = 0
    while i < len(data) and (data[i] & 0xC0) == 0x80:
        i += 1
    if i:
        data = data[i:]
    text = data.decode(errors="replace")
    raw = text.encode()
    if len(raw) > limit:
        # Replacement characters (U+FFFD) expand 1 bad byte into 3 bytes; re-cap cleanly.
        raw = raw[-limit:]
        j = 0
        while j < len(raw) and (raw[j] & 0xC0) == 0x80:
            j += 1
        text = raw[j:].decode(errors="ignore")
    return text


def say(monitor, message):
    """Progress line for the controller's activity log (stderr only without a monitor)."""
    if monitor is not None:
        monitor.note(message)
    else:
        print(message, file=sys.stderr)


def trial_error_summary(err, limit=1500):
    """First compiler problem lines of a failed trial; the 8 KiB build tail stays in the activity log."""
    lines = [" ".join(line.split()) for line in str(err).splitlines()]
    return "\n".join(line for line in lines if line)[:limit]


def report_trial(client, track, monitor, *, title, release, paths, candidate_id, result, error="", seconds=0.0, job_id=0, **evidence):
    """Record one trial build on the controller's build history (patch screen).

    Failed candidates never become patches, so without this record a Debian track that keeps
    failing shows nothing on the patch screen. Best effort: an older controller without the
    endpoint, or a network error, must not stop collection.
    """
    if client is None:
        return
    builder = monitor.claim.get("builder", "") if monitor is not None else ""
    report = dict(builder=builder, title=title, release=release, paths=list(paths), candidate_id=candidate_id,
                  result=result, error=error, seconds=round(max(0.0, seconds), 1), job_id=job_id or 0, **evidence)
    try:
        client.request("/api/builder/kernels/" + track + "/trials", report)
    except (OSError, ValueError, urllib.error.URLError) as err:
        if isinstance(err, urllib.error.HTTPError):
            err.close()
        say(monitor, f"시험 빌드 기록 보고 건너뜀: {short_error(err)}")


class NativeMonitor:
    limit = 256 * 1024  # model.BuilderLogLimit
    failure_tail = 60   # compiler lines kept in the activity log when a compile fails

    def __init__(self, client, claim, jobs, work, history=None):
        self.client, self.claim = client, claim
        self.jobs, self.disk = jobs, work.parent
        self.activity = {"kernel": claim["native_track"], "phase": "idle", "message": "다음 작업 조회 대기"}
        self.compile_dir = None
        self.log = ""
        self.truncated = False
        # The timer runs one oneshot poll per minute, so the activity log that the
        # controller shows (like the Ubuntu builder's process log) lives on disk.
        self.history = history
        self.lock = threading.RLock()

    def redact(self, text):
        token = getattr(self.client, "token", "")
        if isinstance(token, str) and token:
            return text.replace(token, "[REDACTED]")
        return text

    def read_history(self):
        if self.history is None:
            return "", False
        try:
            with self.history.open("rb") as stream:
                end = stream.seek(0, os.SEEK_END)
                stream.seek(max(0, end - self.limit))
                data = stream.read(self.limit)
        except OSError:
            return "", False
        truncated = end > self.limit
        text = _utf8_tail(data, self.limit, drop_partial_line=truncated)
        return self.redact(text), truncated

    def note(self, message):
        """Append one timestamped line to the persistent activity log; consecutive repeats for a track collapse."""
        clean = self.redact(" ".join(str(message).split())[:4000])
        print(clean, file=sys.stderr)
        if self.history is None:
            return
        prefix = f"[{self.claim['native_track']}] "
        with self.lock:
            text, _ = self.read_history()
            for line in reversed(text.splitlines()):
                _, sep, rest = line.partition(" ")[2].partition(" ")
                if sep and rest.startswith(prefix):
                    if rest == prefix + clean:
                        return
                    break
            stamp = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
            self.append_history(f"{stamp} {prefix}{clean}\n")

    def append_history(self, block):
        """Append to the activity log. The file grows to twice the heartbeat limit before
        it is compacted to ~1.25× the limit so heartbeats keep reporting truncation."""
        if self.history is None:
            return
        block = self.redact(block)
        with self.lock:
            try:
                self.history.parent.mkdir(parents=True, exist_ok=True)
                with self.history.open("ab") as stream:
                    stream.write(block.encode(errors="replace"))
                    size = stream.tell()
                if size > 2 * self.limit:
                    keep = self.limit + self.limit // 4
                    data = self.history.read_bytes()[-keep:]
                    nl = data.find(b"\n")
                    if 0 <= nl < len(data) - 1:
                        data = data[nl + 1:]
                    else:
                        i = 0
                        while i < len(data) and (data[i] & 0xC0) == 0x80:
                            i += 1
                        data = data[i:]
                    tmp = self.history.with_name(self.history.name + ".tmp")
                    tmp.write_bytes(data)
                    os.replace(tmp, self.history)
            except OSError as err:
                print("builder activity log:", err, file=sys.stderr)

    def read_log(self):
        if self.compile_dir is None:
            return
        # kpatch-build writes detailed compiler output under CACHEDIR on Debian 12.
        tails = []
        truncated = False
        for name in ("build.log", "cache/build.log"):
            try:
                with (self.compile_dir / name).open("rb") as stream:
                    end = stream.seek(0, os.SEEK_END)
                    stream.seek(max(0, end - self.limit))
                    chunk = stream.read(self.limit)
            except OSError:
                continue  # Files appear during compilation and disappear at cleanup.
            if chunk:
                tails.append(chunk)
                truncated |= end > self.limit
        if tails:
            data = b"\n".join(tails).decode(errors="replace").encode()
            self.log = data[-self.limit:].decode(errors="ignore")
            self.truncated = truncated or len(data) > self.limit

    def send(self):
        with self.lock:
            try:
                self.read_log()
                mem = {}
                for line in Path("/proc/meminfo").read_text().splitlines():
                    key, _, value = line.partition(":")
                    if key in ("MemTotal", "MemAvailable"):
                        mem[key] = int(value.split()[0]) * 1024
                disk = shutil.disk_usage(self.disk)
                activity = self.activity.copy()
                activity["message"] = self.redact(activity["message"]).encode()[:4000].decode(errors="ignore")
                log, truncated = self.read_history()
                if self.compile_dir is not None and self.log:
                    # Live compiler output follows the activity history while it runs.
                    combined = (log + "── 컴파일 출력 (진행 중) ──\n" + self.redact(self.log)).encode()
                    log = _utf8_tail(combined, self.limit)
                    truncated = truncated or self.truncated or len(combined) > self.limit
                else:
                    log = _utf8_tail(log.encode(), self.limit)
                job_log = _utf8_tail(self.redact(self.log).encode(), self.limit) if activity.get("job_id") else ""
                self.client.request("/api/builder/heartbeat", dict(
                    self.claim, activity=activity, environment="distribution", log=log,
                    job_log=job_log, log_truncated=truncated,
                    resources=dict(cpus=os.cpu_count() or 1, jobs=self.jobs, load1=os.getloadavg()[0],
                                   memory_total=mem["MemTotal"], memory_available=mem["MemAvailable"],
                                   disk_total=disk.total, disk_available=disk.free)))
            except (OSError, ValueError, KeyError) as err:
                print("builder heartbeat:", err, file=sys.stderr)

    @contextmanager
    def running(self, phase, message, job=None):
        self.activity.update(phase=phase, message=message, started_at=datetime.now(timezone.utc).isoformat())
        if job:
            self.activity.update(job_id=job["id"], job_started_at=job["started_at"], version=job["version"])
        if phase != "polling":  # one poll per minute; work_once records the outcome instead
            self.note(f"작업 {job['id']} v{job['version']}: {message}" if job else message)
        self.send()
        stop = threading.Event()
        def repeat():
            while not stop.wait(10):
                self.send()
        thread = threading.Thread(target=repeat, daemon=True)
        thread.start()
        try:
            yield
        except Exception as err:
            self.activity = dict(kernel=self.claim["native_track"], phase="failed",
                                 message=self.redact(str(err)).encode()[-4000:].decode(errors="ignore"))
            self.note("오류: " + short_error(err))
            raise
        else:
            self.activity = dict(kernel=self.claim["native_track"], phase="idle", message="다음 작업 조회 대기")
        finally:
            stop.set()
            thread.join()
            self.send()

    @contextmanager
    def compiler(self, work, message):
        previous = self.activity
        with self.lock:
            self.activity = dict(previous, phase="building" if previous.get("job_id") else "trial", message=message)
            self.compile_dir = work
            self.log, self.truncated = "", False
        self.note("컴파일 시작: " + message)
        self.send()
        started = time.monotonic()
        try:
            yield
        except Exception as err:
            with self.lock:
                self.read_log()
            elapsed = round(time.monotonic() - started)
            self.note(f"컴파일 실패 ({elapsed}초): {message}: {short_error(err)}")
            if self.log:
                with self.lock:
                    self.append_history(f"── 컴파일 출력 마지막 {self.failure_tail}줄: {message} ──\n"
                                        + tail_lines(self.log, self.failure_tail) + "\n")
            raise
        else:
            self.note(f"컴파일 완료 ({round(time.monotonic() - started)}초): {message}")
        finally:
            with self.lock:
                self.read_log()
                self.compile_dir = None
                self.activity = previous


def work_once(client, plan, inputs, name, work, prepare_target=None, can_collect=False, collect=None, history=None):
    require_build_target(plan)
    track = inputs["proof"]["track"]
    claim = {"builder": name, "series": plan["distro"] + plan["release"], "native_track": track, "kernels": [track]}
    if plan.get("debian_collector") == "commits":
        claim["can_prerelease"] = True
    verifier = shutil.which("kpctl-builder")
    if verifier:
        try:
            claim["binary_sha256"] = digest(Path(verifier))
        except OSError as err:
            print("module verifier fingerprint:", err, file=sys.stderr)
    if can_collect:
        if plan.get("debian_collector") == "compare":
            claim["debian_compare"] = True
        else:
            claim["can_collect_reviewed"] = True
        claim["can_auto_discover"] = True
        claim["can_check_upstream"] = True
    monitor = NativeMonitor(client, claim, plan.get("jobs", 2), work, history)
    with monitor.running("polling", "컨트롤러 작업 조회 중"):
        task = client.request("/api/builder/next", claim)
        if not task:
            monitor.note("대기 중인 빌드 작업·수집 요청 없음")
    if not task:
        return
    if task.get("reviewed_candidates") or task.get("auto_discover") or task.get("check_upstream"):
        require(can_collect and not task.get("job", {}).get("id"), "unexpected collection task")
        if task.get("reviewed_candidates"):
            items = task["reviewed_candidates"]
            activity, done = "배포판 릴리스와 후보 확인 중", "후보 확인 완료"
        elif task.get("auto_discover"):
            items = {"auto_discover": True}
            activity, done = "배포판 릴리스와 후보 확인 중", "후보 확인 완료"
        else:
            items = {"check_upstream": True}
            activity, done = "최신 공식 서명 릴리스 확인 중", "최신 릴리스 확인 완료"
        if collect is None:
            return items
        with monitor.running("discovering", activity):
            collect(items, monitor)
            monitor.note(done)
        return
    job = task["job"]
    result = {"builder": name, "job_started_at": job["started_at"]}
    with monitor.running("building", "서명 패키지와 커널 빌드 입력 확인 중", job):
        try:
            preview = job.get("prerelease", False)
            valid_channel = (claim.get("can_prerelease") and job["version"] < 0 and
                             job.get("prerelease_version") == -job["version"]) if preview else job["version"] > 0
            require(job["kernel"] == track and valid_channel, "wrong distro, package, build ID or channel")
            if prepare_target:
                expected = inputs["proof"]
                inputs = prepare_target()
                require(inputs["proof"] == expected, "prepared packages differ from the scheduled receipt")
            with monitor.compiler(work, "누적 모듈 컴파일 및 검증 중"):
                module, file = compile_module(plan, inputs, job["version"], assigned_patches(task), work)
            result.update(success=True, module_name=module, module_base64=base64.b64encode(file.read_bytes()).decode(),
                          distribution_proof=inputs["proof"], log=(monitor.log + "\n" + json.dumps(inputs["proof"])).strip())
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            result.update(success=False, error=str(err), log=(monitor.log + "\n" + str(err)).strip())
        reply = client.request(f"/api/builder/jobs/{job['id']}/result", result)
        require(reply.get("result") == "ok", "controller no longer owns this build attempt")
        require(result["success"], result.get("error", ""))
        monitor.note(f"작업 {job['id']} v{job['version']}: 모듈 {result['module_name']} 제출 완료")


def newer_version(distro, previous, fixed):
    # Call only after validating both package versions against the profile.
    require(distro == "debian", "unsupported distribution")
    return subprocess.run(["dpkg", "--compare-versions", previous, "lt", fixed]).returncode == 0


def verified_active_patches(rows):
    # The controller compares expected_active in the same order used for compilation.
    ids, patches = [], []
    for row in rows:
        content = row["content"].encode()
        expected = row["commit"] + "/" + hashlib.sha256(content).hexdigest()
        require(expected == row.get("candidate_id"), "active candidate hash mismatch or missing legacy receipt")
        ids.append(expected)
        patches.append(content)
    return ids, patches


def process_release(action, plan, base, fixed, *, work, cache, fetch, paths, cves, title,
                    prior=None, parent=None, client=None, reviewed=None, monitor=None, baseline=None):
    distro = plan["distro"]
    preview = action in ("candidate", "changes", "fixed-proof")
    inputs = {"source": base[0]} if preview else base
    require(all(fixed[k] == plan[k] for k in ("distro", "release", "git")) and fixed["revision"] != plan["revision"], "wrong fixed release")
    git(plan, "merge-base", "--is-ancestor", plan["revision"], fixed["revision"])
    tree, proof = prepare(fixed, work / "fixed", cache, fetch, source_only=True)
    require(newer_version(distro, plan["version"], fixed["version"]), "fixed package must be newer than target")
    fixed_receipt = {**proof, "abi": fixed["abi"], "version": fixed["version"]}
    if action == "fixed-proof":
        print(json.dumps(fixed_receipt, indent=2))
        return
    if action == "changes":
        for state, path in changed_sources(inputs["source"], tree):
            print(state, path, sep="\t")
        return
    parent_id = ""
    start = inputs["source"]
    require(bool(prior) == bool(parent), "incremental delta requires previous release and parent pin")
    if prior:
        require(all(prior[k] == plan[k] for k in ("distro", "release", "git"))
                and prior["revision"] not in (plan["revision"], fixed["revision"]), "invalid predecessor")
        git(plan, "merge-base", "--is-ancestor", plan["revision"], prior["revision"])
        git(plan, "merge-base", "--is-ancestor", prior["revision"], fixed["revision"])
        start, receipt = prepare(prior, work / "previous", cache, fetch, source_only=True)
        prior_release = dict(receipt, abi=prior["abi"], version=prior["version"])
        require(parent["fixed"] == prior_release and sorted(set(paths)) == parent["paths"],
                "previous signed release or paths differ from parent pin")
        if preview:
            # Source-only review has authenticated every base field except the live image build ID.
            expected_base = dict(base[1], track=parent["base"]["track"])
        else:
            expected_base = inputs["proof"]
        require(parent["base"] == expected_base, "parent base mismatch")
        require(newer_version(distro, plan["version"], prior["version"])
                and newer_version(distro, prior["version"], fixed["version"]),
                "previous package must be newer than base and older than fixed")
        parent_id = parent["candidate_id"]
        require(re.fullmatch(re.escape(prior["revision"]) + r"/[0-9a-f]{64}", parent_id)
                and parent_id.endswith("/" + parent["sha256"]), "invalid parent candidate ID")
    patch = candidate(start, tree, paths)
    checksum = hashlib.sha256(patch.encode()).hexdigest()
    candidate_id = fixed["revision"] + "/" + checksum
    require(all(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", c) for c in cves), "invalid reviewed CVE")
    if action == "candidate-proof" or reviewed is not None:
        receipt = dict(base=inputs["proof"], fixed=fixed_receipt, paths=sorted(set(paths)),
                       cves=sorted(set(cves)), parent_candidate=parent_id, sha256=checksum, candidate_id=candidate_id)
        if action == "candidate-proof":
            if title:
                receipt["title"] = title
            print(json.dumps(receipt, indent=2))
            return
        require(all(receipt[k] == reviewed[k] for k in receipt), "reconstructed candidate differs from independent review")
    if action == "candidate":
        sys.stdout.write(patch)
        return
    require(title, "reviewed title required")
    path = "/api/builder/kernels/" + inputs["proof"]["track"]
    known = client.request(path + "/known")
    commits = known.get("commits") or []
    if candidate_id in commits or fixed["revision"] in commits:
        return
    active_ids, active = verified_active_patches(known.get("active_patches") or [])
    if parent_id:
        require(parent_id in active_ids, "parent is no longer active")
    record = dict(title=title, release=fixed.get("version", ""), paths=sorted(set(paths)), candidate_id=candidate_id)
    if baseline is not None:
        baseline.usable(plan, inputs)  # built once, outside the trial's own time
    started = time.monotonic()
    try:
        compile_trial(plan, inputs, active + [patch.encode()], work / "trial", title, monitor, baseline)
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        report_trial(client, inputs["proof"]["track"], monitor, result="failed", error=trial_error_summary(err),
                     seconds=time.monotonic() - started, **record)
        raise
    seconds = time.monotonic() - started
    added = dict(parent_candidate=parent_id, fixed_release=fixed_receipt, commit=fixed["revision"], title=title, cves=cves, content=patch)
    request = {"expected_active": active_ids, "patches": [added]}
    if reviewed is not None:
        request["reviewed_base"] = inputs["proof"]
    reply = client.request(path + "/discovered", request)
    print(json.dumps(reply))
    report_trial(client, inputs["proof"]["track"], monitor, result="passed", job_id=reply.get("job_id") or 0,
                 seconds=seconds, **record)
    say(monitor, f"후보 {candidate_id} 제출: 패치 {reply.get('added_patches', 0)}건, 작업 {reply.get('job_id', '-')}")


def reviewed_plan(base, fixed):
    require(base["distro"] == "debian", "unsupported distribution")
    stable = DEBIAN[base["release"]][0]
    suite = next((s for s in (stable, stable + "-security") if fixed["signer"] in KEYS[s]), None)
    require(suite, "no matching Debian suite for the reviewed signer")
    require(re.fullmatch(r"[0-9a-f]{40}", fixed["revision"]), "invalid fixed revision")
    return dict(base, suite=suite, **{k: fixed[k] for k in ("version", "abi", "revision")})


def _fetch_packaging_git(plan):
    require(git(plan, "remote", "get-url", "origin") == SALSA, "wrong packaging Git origin")
    subprocess.run(["git", "-C", plan["git"], "fetch", "--tags", "origin", "+refs/heads/*:refs/remotes/origin/*"],
                   env={**os.environ, "GIT_ALLOW_PROTOCOL": "https", "GIT_TERMINAL_PROMPT": "0"}, check=True)


def collect_reviewed(client, plan, base_proof, items, cache, work, monitor=None):
    _fetch_packaging_git(plan)
    failures = []
    baseline = Baseline(work / "reviewed-baseline", monitor)
    for item in items:
        pin = item["pin"]
        try:
            require(pin["base"] == base_proof, "independent base receipt differs from installed track")
            parent = item.get("previous")
            require((parent["candidate_id"] if parent else "") == pin["parent_candidate"], "wrong reviewed predecessor")
            fixed = reviewed_plan(plan, pin["fixed"])
            prior = reviewed_plan(plan, parent["fixed"]) if parent else None
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                scratch = Path(tmp)
                base = prepare(plan, scratch / "base", cache, True)
                title = pin.get("title") or f"{fixed['version']} ({', '.join(pin['paths'])})"
                process_release("collect", plan, base, fixed, work=scratch, cache=cache, fetch=True,
                                paths=pin["paths"], cves=pin["cves"], title=title, prior=prior, parent=parent,
                                client=client, reviewed=pin, monitor=monitor, baseline=baseline)
            break  # Give the resulting cumulative job priority on the next poll.
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
            say(monitor, f"검토 후보 {pin['candidate_id']} 수집 실패: {short_error(err)}")
            failures.append(pin["candidate_id"])
    require(not failures, "reviewed collection failed: " + ", ".join(failures))


def _patch_paths(content):
    paths = []
    for line in content.splitlines():
        if line.startswith("diff --git "):
            parts = line.split()
            if len(parts) == 4 and parts[2].startswith("a/"):
                paths.append(parts[2][2:])
    return paths


def _load_auto_tried(state_path):
    if not state_path or not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_auto_tried(state_path, data):
    if not state_path:
        return
    tmp = state_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, state_path)


def _discover_signed_releases(plan, cache, work, monitor=None):
    distro = plan["distro"]
    found = {}
    latest_version, latest_abi = "", ""
    complete = True
    stable = DEBIAN[plan["release"]][0]
    for suite in (stable + "-security", stable):
        suite_plan = {k: plan[k] for k in ("distro", "release", "git", "keyring")}
        suite_plan["suite"] = suite
        try:
            releases = list(discover(suite_plan, cache, work, True))
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            say(monitor, f"[auto-discover] {suite} 조회 건너뜀: {err}")
            complete = False
            continue
        for item in releases:
            rev = item.get("revision", "")
            ver = item.get("version", "")
            if ver and (not latest_version or newer_version(distro, latest_version, ver)):
                latest_version, latest_abi = ver, item.get("abi", "")
            if not rev or rev == plan["revision"]:
                continue
            if not newer_version(distro, plan["version"], ver):
                continue
            try:
                git(plan, "merge-base", "--is-ancestor", plan["revision"], rev)
            except subprocess.SubprocessError:
                continue
            found.setdefault(rev, dict(plan, **item))
    def cmp_rel(a, b):
        if a["version"] == b["version"]:
            return 0
        return -1 if newer_version(distro, a["version"], b["version"]) else 1
    latest = (latest_version, latest_abi) if complete else ("", "")
    return sorted(found.values(), key=cmp_to_key(cmp_rel)), latest


def _discover_newer_releases(plan, cache, work, monitor=None):
    return _discover_signed_releases(plan, cache, work, monitor)[0]


def _report_latest_release(client, track, latest, monitor=None):
    latest_version, latest_abi = latest
    if not latest_version:
        return False
    report = {"latest_tag": "debian/" + latest_version.replace("~", "_")}
    if latest_abi:
        report["latest_abi"] = latest_abi
    try:
        client.request("/api/builder/kernels/" + track + "/upstream", report)
    except (OSError, ValueError, urllib.error.URLError) as err:
        say(monitor, f"[upstream] 최신 릴리스 보고 건너뜀: {short_error(err)}")
        if isinstance(err, urllib.error.HTTPError):
            err.close()
        return False
    say(monitor, f"[upstream] 최신 공식 서명 릴리스 보고: {latest_version}" + (f" ({latest_abi})" if latest_abi else ""))
    return True


def check_upstream_release(client, plan, base_proof, cache, work, monitor=None):
    """공식 서명 릴리스 메타데이터만 확인해 최신 버전을 컨트롤러에 보고합니다."""
    _fetch_packaging_git(plan)
    _, latest = _discover_signed_releases(plan, cache, work, monitor)
    if latest[0]:
        return _report_latest_release(client, base_proof["track"], latest, monitor)
    say(monitor, "[upstream] 공식 서명 릴리스 전체 확인 실패 — 최신 버전 보고 생략")
    return False


def changed_c_sources(base_tree, fixed_tree):
    return [
        str(rel) for status, rel in changed_sources(base_tree, fixed_tree)
        if status in ("modified", "added") and rel.suffix == ".c"
        and (not str(rel).startswith("arch/") or str(rel).startswith("arch/x86/"))
    ]


def auto_candidate_patches(plan, base_tree, fixed, fixed_tree, latest_by_path, prev_trees, work, cache):
    for index, rel in enumerate(changed_c_sources(base_tree, fixed_tree)):
        parent_id = ""
        start_tree = base_tree
        if rel in latest_by_path:
            parent_id, prev_fixed = latest_by_path[rel]
            if not prev_fixed or not newer_version(plan["distro"], prev_fixed["version"], fixed["version"]):
                continue
            try:
                git(plan, "merge-base", "--is-ancestor", prev_fixed["revision"], fixed["revision"])
            except subprocess.SubprocessError:
                continue
            prev_rev = prev_fixed["revision"]
            if prev_rev not in prev_trees:
                prev_plan = reviewed_plan(plan, prev_fixed)
                prev_tree, _ = prepare(prev_plan, work / f"prev-{prev_rev[:12]}", cache, True, source_only=True)
                prev_trees[prev_rev] = prev_tree
            start_tree = prev_trees[prev_rev]
        try:
            patch = candidate(start_tree, fixed_tree, [rel])
        except ValueError:
            continue
        yield index, rel, parent_id, patch


def trial_auto_candidate(plan, inputs, patches, trial, version, rel, monitor, baseline=None):
    try:
        compile_trial(plan, inputs, patches, trial, f"{version} {rel}", monitor, baseline)
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        say(monitor, f"[auto-discover] {version} {rel} 시험 빌드 건너뜀: {short_error(err)}")
        return str(err)
    return None


def auto_discover_and_collect(client, plan, base_proof, cache, work, state_path=None, monitor=None):
    """공식 서명 릴리스에서 새 커널 수정(.c)을 자동 탐색·시험 컴파일해 컨트롤러에 자동 핀 등록합니다."""
    _fetch_packaging_git(plan)

    newer, latest = _discover_signed_releases(plan, cache, work, monitor)
    _report_latest_release(client, base_proof["track"], latest, monitor)
    if not newer:
        say(monitor, "[auto-discover] 기준보다 새로운 공식 서명 릴리스 없음")
        return False
    say(monitor, "[auto-discover] 새 공식 서명 릴리스 " + ", ".join(r["version"] for r in newer))

    track = base_proof["track"]
    api_base = "/api/builder/kernels/" + track
    known = client.request(api_base + "/known") or {}
    known_commits = set(known.get("commits") or [])
    active_rows = known.get("active_patches") or []
    active_ids, active_bytes = verified_active_patches(active_rows)
    latest_by_path = {}
    for row in active_rows:
        for rel in _patch_paths(row["content"]):
            # A commit delta did not advance the entire file to this release.
            previous = None if row.get("debian_commit") else row.get("fixed_release")
            latest_by_path[rel] = (row["candidate_id"], previous)

    tried = _load_auto_tried(state_path)
    base_inputs = None
    baseline = Baseline(work / "auto-baseline", monitor)
    prev_trees = {}

    for idx, fixed in enumerate(newer):
        if fixed["revision"] in known_commits:
            continue
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            scratch = Path(tmp)
            if base_inputs is None:
                base_inputs = prepare(plan, work / "auto-base", cache, True)
                require(base_inputs["proof"] == base_proof, "prepared base differs from track receipt")
            try:
                fixed_tree, fixed_proof = prepare(fixed, scratch / f"fixed-{idx}", cache, True, source_only=True)
            except (OSError, ValueError, subprocess.SubprocessError) as err:
                say(monitor, f"[auto-discover] {fixed['version']} 소스 준비 건너뜀: {err}")
                continue
            fixed_receipt = {**fixed_proof, "abi": fixed["abi"], "version": fixed["version"]}
            candidates = auto_candidate_patches(plan, base_inputs["source"], fixed, fixed_tree,
                                                latest_by_path, prev_trees, work, cache)
            for index, rel, parent_id, patch in candidates:
                checksum = hashlib.sha256(patch.encode()).hexdigest()
                candidate_id = fixed["revision"] + "/" + checksum
                if candidate_id in known_commits or candidate_id in tried:
                    continue
                baseline.usable(plan, base_inputs)  # built once, outside the trial's own time
                started = time.monotonic()
                failure = trial_auto_candidate(plan, base_inputs, active_bytes + [patch.encode()],
                                               scratch / f"trial-{index}", fixed["version"], rel, monitor, baseline)
                trial = dict(title=f"{fixed['version']} ({rel})", release=fixed["version"], paths=[rel],
                             candidate_id=candidate_id, seconds=time.monotonic() - started)
                if failure is not None:
                    tried[candidate_id] = failure[:400]
                    _save_auto_tried(state_path, tried)
                    report_trial(client, track, monitor, result="failed", error=trial_error_summary(failure), **trial)
                    continue
                added = dict(
                    parent_candidate=parent_id,
                    fixed_release=fixed_receipt,
                    commit=fixed["revision"],
                    title=f"{fixed['version']} ({rel})",
                    cves=[],
                    content=patch,
                )
                req = {
                    "expected_active": active_ids,
                    "reviewed_base": base_proof,
                    "auto_pin": True,
                    "patches": [added],
                }
                reply = client.request(api_base + "/discovered", req)
                print(json.dumps(reply))
                report_trial(client, track, monitor, result="passed", job_id=reply.get("job_id") or 0, **trial)
                say(monitor, f"[auto-discover] {fixed['version']} {rel} 시험 빌드 통과 → 자동 핀 등록·작업 {reply.get('job_id', '-')}")
                return True
    say(monitor, "[auto-discover] 시험할 새 후보 없음")
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["discover", "history", "inspect", "candidate-proof", "prepare", "fixed-proof", "changes", "candidate", "collect", "work", "compare-commits"])
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--work-dir", type=Path, help="private scratch parent with room for extracted debug packages and baseline")
    parser.add_argument("--fetch", action="store_true", help="download missing inputs from official archive hosts")
    parser.add_argument("--proof", type=Path, help="verified prepare receipt for cheap work polling")
    parser.add_argument("--controller", type=Path, help="controller_url, ca_file, token_file, builder")
    parser.add_argument("--fixed", type=Path, help="later signed distribution release plan")
    parser.add_argument("--path", action="append", default=[])
    parser.add_argument("--title")
    parser.add_argument("--previous", type=Path, help="previous signed fixed release plan for an incremental delta")
    parser.add_argument("--parent-pin", type=Path, help="independent candidate-proof for the previous delta on exactly these paths")
    parser.add_argument("--limit", type=int, help="maximum number of signed releases to display")
    parser.add_argument("--cve", action="append", default=[])
    opts = parser.parse_args()
    if opts.proof and opts.action not in ("work", "compare-commits"):
        parser.error("--proof is only used for work and compare-commits")
    plan = json.loads(opts.plan.read_text())
    distro, rel = plan["distro"], plan["release"]
    require(distro == "debian" and rel in DEBIAN, "unsupported distribution or release")
    if opts.action in ("prepare","collect", "work", "candidate-proof"):
        require_build_target(plan)
    if opts.action in ("collect", "work") and not opts.controller:
        parser.error("collect and work require --controller worker.json")
    if opts.action == "history":
        suite, series = DEBIAN[rel]
        require(plan["suite"] in (suite, suite + "-security"), "unsupported Debian suite")
        branch = f"debian/{series}/{plan['suite']}"
        require(git(plan, "remote", "get-url", "origin") == SALSA, "wrong Git origin")
        print(git(plan, "log", "-80", "--format=%H %s %D", "refs/remotes/origin/" + branch))
        return
    require(opts.cache and opts.work_dir, "--cache and --work-dir required")
    with tempfile.TemporaryDirectory(dir=opts.work_dir) as scratch:
        work = Path(scratch).resolve()
        if opts.action == "discover":
            require(opts.limit is None or 1 <= opts.limit <= 100, "invalid tag limit")
            count = 0
            for released in discover(plan, opts.cache.resolve(), work, opts.fetch):
                print(json.dumps(released),flush=True)
                count += 1
                if opts.limit and count >= opts.limit:
                    break
            require(count, "no signed releases matched available official Git refs and package archives")
            return
        preview = opts.action in ("candidate", "changes", "fixed-proof")
        def target_inputs():
            return prepare(plan, work / "base", opts.cache.resolve(), opts.fetch, source_only=preview)
        if opts.action in ("work", "compare-commits"):
            require(opts.controller, "worker.json required")
            config = json.loads(opts.controller.read_text())
            # Older post-merge updaters can copy only the driver and native_inputs.py.
            # Keep conventional file-mode workers usable through that upgrade.
            mode = config.get("debian_collector", plan.get("debian_collector", "files"))
            if opts.action == "compare-commits" or mode != "files":
                from debian_collector import configure, collect as collect_commits
            if opts.action == "compare-commits":
                require_build_target(plan)
                require(opts.fixed and opts.proof, "comparison requires --fixed and --proof")
                plan = configure(plan, dict(config, debian_collector="compare", prerelease_tag=""))
                result = collect_commits(sys.modules[__name__], Controller(config), plan, json.loads(opts.proof.read_text()),
                                         opts.cache.resolve(), work, fixed=json.loads(opts.fixed.read_text()), fetch=opts.fetch)
                print(json.dumps(result, ensure_ascii=False))
                return
            plan = configure(plan, config) if mode != "files" else dict(plan, debian_collector=mode)
            # Shared by every track's oneshot run; survives the per-run scratch directory.
            history = opts.work_dir.resolve() / "activity.log"
            if opts.proof:
                receipt = json.loads(opts.proof.read_text())
                require(receipt["revision"] == plan["revision"], "wrong polling receipt for plan")
                client = Controller(config)
                def collect(items, monitor):
                    if isinstance(items, dict) and items.get("check_upstream"):
                        check_upstream_release(client, plan, receipt, opts.cache.resolve(), work, monitor)
                    elif isinstance(items, dict) and items.get("auto_discover"):
                        if plan.get("debian_collector", "files") == "files":
                            auto_discover_and_collect(client, plan, receipt, opts.cache.resolve(), work,
                                                      state_path=opts.proof.parent / "auto-tried.json", monitor=monitor)
                        else:
                            collect_commits(sys.modules[__name__], client, plan, receipt, opts.cache.resolve(), work, monitor)
                    else:
                        collect_reviewed(client, plan, receipt, items, opts.cache.resolve(), work, monitor)
                work_once(client, plan, {"proof": receipt}, config["builder"], work / "build", target_inputs,
                          can_collect=opts.fetch, collect=collect, history=history)
            else:
                work_once(Controller(config), plan, target_inputs(), config["builder"], work / "build", history=history)
            return
        base = target_inputs()
        if opts.action in ("inspect","prepare"):
            print(json.dumps(base["proof"], indent=2))
            return
        require(opts.fixed and (opts.action in ("changes", "fixed-proof") or opts.path), "supply a later signed --fixed plan and every reviewed --path")
        fixed = json.loads(opts.fixed.read_text())
        client = Controller(json.loads(opts.controller.read_text())) if opts.action == "collect" else None
        prior = json.loads(opts.previous.read_text()) if opts.previous else None
        parent = json.loads(opts.parent_pin.read_text()) if opts.parent_pin else None
        process_release(opts.action, plan, base, fixed, work=work, cache=opts.cache.resolve(), fetch=opts.fetch,
                        paths=opts.path, cves=opts.cve, title=opts.title, prior=prior, parent=parent, client=client)



if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        sys.exit(str(e))
