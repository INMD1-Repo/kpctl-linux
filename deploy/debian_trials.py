"""Native trial result cache and bounded reduction of cumulative failures."""
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

from debian_candidates import sha256
from native_inputs import digest, require, run


def environment(plan, inputs, compiler):
    tools = {}
    for name in sorted({compiler, "gcc", "ld", "objcopy", "kpatch-build", "kpctl-builder"}):
        path = shutil.which(name)
        require(path, "missing trial tool: " + name)
        tools[name] = digest(Path(path))
    for path in (shutil.which("create-diff-object"), "/usr/local/libexec/kpatch/create-diff-object",
                 "/usr/libexec/kpatch/create-diff-object", "/usr/local/share/kpctl/kpatch-ref"):
        if path and Path(path).is_file():
            tools[str(path)] = digest(Path(path))
    return dict(schema=1, proof=inputs["proof"], config=digest(inputs["config"]),
                symvers=digest(inputs["symvers"]), tools=tools, gcc=run(compiler, "--version"),
                directories=plan.get("build_dirs", []))


def fingerprint(env, patches):
    # Ordered content hashes, not paths, timestamps, or a set of IDs.
    data = dict(environment=env, patches=[sha256(patch) for patch in patches])
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())


class Trials:
    def __init__(self, cache, env, build):
        self.root = cache / "commit-trials"
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.env = env
        self.build = build
        self.hits = 0
        self.attempts = 0

    def cached(self, patches):
        key = fingerprint(self.env, patches)
        path = self.root / (key + ".json")
        if path.is_file():
            try:
                record = json.loads(path.read_text())
                if record.get("key") == key and isinstance(record["error"], str):
                    return record["error"]
            except (ValueError, KeyError, AttributeError):
                pass
        return None

    def test(self, patches):
        cached = self.cached(patches)
        if cached is not None:
            self.hits += 1
            return cached
        key = fingerprint(self.env, patches)
        path = self.root / (key + ".json")
        self.attempts += 1
        error = self.build(patches) or ""
        # Never remember disk, compiler, worker or other transient failures.
        if not error or re.search(r"unsupported section change|patch does not apply|Hunk #\d+ FAILED", error):
            with tempfile.NamedTemporaryFile(dir=self.root, mode="w", delete=False) as f:
                json.dump(dict(key=key, error=error[:2000]), f)
            os.replace(f.name, path)
        return error

    def run(self, standalone, delta, active, required, budget=16):
        error = self.test([standalone])
        if error:
            return "single", error, []
        if not active and delta == standalone:
            return "passed", "", []
        error = self.test([row["content"].encode() for row in active] + [delta])
        if not error:
            return "passed", "", []
        if not error.startswith("livepatch build failed") or not active:
            return "cumulative", error, []
        # Preserve order, mandatory dependencies and the same failure signature.
        # Try complements too: the minimal reproducer may need several patches.
        def reproduces(rows):
            nonlocal budget
            budget -= 1
            ids = set()
            for row in rows:
                meta = row.get("debian_commit", {})
                deps = set(meta.get("required", [])) | set(meta.get("parents", {}).values())
                if row.get("parent_candidate"):
                    deps.add(row["parent_candidate"])
                if not deps <= ids:
                    return False
                ids.add(row["candidate_id"])
            if not set(required) <= ids:
                return False
            result = self.test([row["content"].encode() for row in rows] + [delta])
            return result and result.splitlines()[:2] == error.splitlines()[:2]

        remaining = list(active)
        granularity = 2
        while len(remaining) > 1 and budget > 0:
            width = (len(remaining) + granularity - 1) // granularity
            for start in range(0, len(remaining), width):
                subset = remaining[:start] + remaining[start + width:]
                if budget <= 0:
                    break
                if reproduces(subset):
                    remaining = subset
                    granularity = max(2, granularity - 1)
                    break
            else:
                if granularity >= len(remaining):
                    break
                granularity = min(len(remaining), 2 * granularity)
        return "cumulative", error, [row["candidate_id"] for row in remaining]
