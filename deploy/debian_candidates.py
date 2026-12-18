"""Classify whole commit sets and materialize a single, sorted native delta."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

from native_inputs import require


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def policy(candidate, decisions):
    if candidate.get("review"):
        return "review", candidate["review"]
    rows = [decisions[cve] for cve in candidate["cves"]]
    for channel in ("review", "trial", "prerelease", "release"):
        for row in rows:
            if row["channel"] == channel:
                return channel, row["reason"]
    return "skip", "기준에서 수정되었거나 영향 없음"


def object_inputs(tree):
    """Record dependency names once, only on a complete, verified baseline."""
    included = set()
    for directory, _, names in os.walk(tree):
        for name in names:
            if name.endswith(".cmd"):
                data = (Path(directory) / name).read_bytes()
                for path in re.findall(rb'(?:^|[\s/])([\w.-]+\.c)(?=\s|$)', data):
                    included.add(os.fsdecode(path))
    return included


def unbuilt(paths, tree, included):
    # A missing object is conclusive only for existing, standalone C files.
    return bool(tree and paths) and all(
        p.endswith(".c") and (tree / p).is_file() and
        not (tree / p).with_suffix(".o").exists() and Path(p).name not in included for p in paths)


def classify(paths, diffs):
    if not paths:
        return "review", "empty delta"
    if all(p.endswith(".S") or Path(p).name.startswith(("Kconfig", "Makefile", "Kbuild")) for p in paths):
        return "skip", "어셈블리 또는 빌드 설정만 변경"
    if any(not re.fullmatch(r"(?:[\w-]+/)+[\w.-]+\.[ch]", p, re.ASCII) or ".." in Path(p).parts or
           p.startswith(("tools/", "scripts/", "samples/", "Documentation/")) or
           (p.startswith("arch/") and not p.startswith("arch/x86/")) for p in paths):
        return "review", "지원 범위 밖의 경로가 포함됨"
    init_only = True
    sensitive = False
    for diff in diffs:
        if re.search(r"(?m)^(?:new file|deleted file|old mode|new mode|GIT binary patch|rename |copy )", diff):
            return "review", "파일 추가·삭제·모드 변경 또는 바이너리"
        hunks = re.split(r"(?m)^@@ [^\n]*?@@", diff)[1:]
        if not hunks:
            return "review", "변경 문맥 없음"
        for hunk in hunks:
            context = hunk.partition("\n")[0]
            changed = "\n".join(line[1:] for line in hunk.splitlines()[1:] if line.startswith(("+", "-")))
            if not re.search(r"\b__init\b", context) and not (changed.strip() and all(
                    "__init" in line for line in changed.splitlines() if line.strip())):
                init_only = False
            # A field or initializer may be visible only in the enclosing
            # hunk heading, not on the actual changed lines.
            sensitive |= bool(("(" not in context and "__init" not in context) or re.search(r"(?m)^\s*(?:typedef\s+)?(?:struct|union|enum)\b[^;()]*\{", context + "\n" + changed)
                              or re.search(r"(?m)^\s*static\s+[^;\n(]*[=;\[]", context + "\n" + changed)
                              or re.search(r"(?m)^\s*\.\w+\s*=", changed))
    if init_only:
        return "skip", "__init 전용 변경"
    if sensitive or any(p.endswith(".h") for p in paths):
        return "trial", "구조체·정적 데이터 또는 헤더 변경"
    return "", ""


def raw_diff(history, *args):
    return subprocess.check_output(["git", "--git-dir", history.repo, "diff", "--no-renames",
                                    "--no-ext-diff", "--no-textconv", "--full-index", "--binary", *args],
                                   env=history.env)


def prepare_units(history, candidate):
    units, paths, diffs = [], set(), []
    for sha in candidate["commits"]:
        require(re.fullmatch("[0-9a-f]{40}", sha), "invalid unit")
        data = raw_diff(history, sha + "^", sha)
        units.append(dict(sha=sha, sha256=sha256(data)))
        paths.update(history.git("diff", "--name-only", "--no-renames", sha + "^", sha).splitlines())
        diffs.append(data.decode())
    return units, sorted(paths), diffs


def materialize(history, base, units, diffs, active):
    # An already-active prerequisite is used once, with exactly the body
    # pinned by the controller. Do not embed it again in the new delta.
    available = {}
    for row in active:
        for unit in row.get("debian_commit", {}).get("units", []):
            available[unit["sha"]] = row["candidate_id"]
            available[unit["sha256"]] = row["candidate_id"]
    required = {available[key] for unit in units for key in unit.values() if key in available}
    for row in reversed(active):
        if row["candidate_id"] in required:
            meta = row["debian_commit"]
            required.update(meta.get("required", []))
            required.update(meta.get("parents", {}).values())
    history.git("read-tree", base)
    parents, ordered = {}, []
    for row in active:
        for path in re.findall(r"(?m)^diff --git a/(\S+) b/", row["content"]):
            parents[path] = row["candidate_id"]
        if row["candidate_id"] in required:
            history.git("apply", "--cached", "--whitespace=nowarn", "-", data=row["content"].encode())
            ordered.append(row["candidate_id"])
    require(len(ordered) == len(required), "missing active dependency")
    start = history.git("write-tree")
    for unit, diff in zip(units, diffs):
        if not any(key in available for key in unit.values()):
            history.git("apply", "--cached", "--whitespace=nowarn", "-", data=diff.encode())
    data = raw_diff(history, "--cached", start)
    paths = history.git("diff", "--cached", "--no-renames", "--name-only", start).splitlines()
    require(data and paths == sorted(set(paths)), "empty or invalid commit delta")
    return data, paths, {p: parents[p] for p in paths if p in parents}, ordered
