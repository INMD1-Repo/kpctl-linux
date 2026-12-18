"""Commit selection, diagnostics and opt-in publication for the native worker."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import time

from debian_candidates import classify, materialize, object_inputs, policy, prepare_units, sha256, unbuilt
from debian_history import History, stable_tag, verified_tag
from debian_trials import Trials, environment
from native_inputs import git, prepare, require


def configure(plan, settings):
    mode = settings.get("debian_collector", plan.get("debian_collector", "files"))
    require(mode in ("files", "compare", "commits"), "unknown debian_collector")
    if mode == "files":
        return plan if plan.get("debian_collector", "files") == mode else dict(plan, debian_collector=mode)
    require(plan["release"] == "12", "commit collector requires bookworm")
    options = {"debian_collector": mode}
    for key in ("stable_git", "stable_keyring", "prerelease_tag", "vulns_git"):
        options[key] = settings.get(key, plan.get(key, ""))
    for key in ("stable_git", "stable_keyring"):
        require(Path(options[key]).is_absolute(), f"{key} must be an absolute path")
    return dict(plan, **options)


def select(history, base, target, cache, feed):
    request = dict(distro="debian", repo=str(history.repo), base=base["ref"], latest=target["ref"],
                   cache=str(cache), feed=feed)
    data = subprocess.check_output(["kpctl-builder", "-debian-range"], input=json.dumps(request).encode(),
                                   env=dict(os.environ, GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1"))
    return json.loads(data)


def group_candidates(history, candidates):
    """Use mainline as a lookup key, then verify identical patches before merging."""
    groups = {}
    result = []
    for c in candidates:
        key = c.get("mainline") or c["fix"]
        if key not in groups:
            groups[key] = c
            result.append(c)
            continue
        old = groups[key]
        def patch_id(item):
            raw = subprocess.check_output(["git", "--git-dir", history.repo, "show", "--format=", item["fix"]],
                                          env=history.env)
            return subprocess.check_output(["git", "patch-id", "--stable"], input=raw).split()[:1]
        before = patch_id(old)
        if before and before == patch_id(c) and not (old.get("review") or c.get("review")):
            old["cves"] = sorted(set(old["cves"] + c["cves"]))
        else:
            old["review"] = c["review"] = "동일 상류 수정의 서로 다른 백포트 확인 필요"
            result.append(c)
    return result


class Collection:
    def __init__(self, driver, client, plan, inputs, cache, work, monitor, fetch=False):
        self.driver, self.client, self.plan, self.inputs = driver, client, plan, inputs
        self.cache, self.work, self.monitor = cache, work, monitor
        self.track = inputs["proof"]["track"]
        self.api = "/api/builder/kernels/" + self.track
        self.compare = plan["debian_collector"] == "compare"
        self.baseline = driver.Baseline(work / "commit-baseline", monitor)
        self.included = None
        self.trials = None
        self.history = History(work / "history.git", Path(plan["stable_git"]))
        self.base = self.history.release(plan, inputs["source"], inputs["proof"], cache, plan, fetch)

    def build(self, patches):
        return self.driver.trial_auto_candidate(self.plan, self.inputs, patches, self.work / "commit-trial",
                                                self.label, self.title, self.monitor, self.baseline)

    def report(self, **record):
        self.driver.report_trial(self.client, self.track, self.monitor, comparison=self.compare,
                                 release=self.label, **record)

    def run(self, fixed, fetch):
        started = time.monotonic()
        self.fixed = None
        counts = Counter()
        if fixed:
            require(all(fixed[k] == self.plan[k] for k in ("distro", "release", "git")) and
                    self.driver.newer_version("debian", self.plan["version"], fixed["version"]), "wrong fixed release")
            git(self.plan, "merge-base", "--is-ancestor", self.plan["revision"], fixed["revision"])
            tree, proof = prepare(fixed, self.work / "fixed", self.cache, fetch, source_only=True)
            self.fixed = dict(proof, abi=fixed["abi"], version=fixed["version"])
            self.target = self.history.release(fixed, tree, proof, self.cache, self.plan, fetch)
            self.label = fixed["version"]
            if self.compare:
                counts["files"] = len(self.driver.changed_c_sources(self.inputs["source"], tree))
        else:
            self.label = self.plan["prerelease_tag"]
            tag = verified_tag(Path(self.plan["stable_git"]), self.label, Path(self.plan["stable_keyring"]), fetch)
            require(self.driver.newer_version("debian", stable_tag(self.plan["version"])[1:], self.label[1:]),
                    "preview tag is not newer than the base")
            self.target = dict(tag, ref=tag["stable_sha"], tree=self.history.git("rev-parse", tag["stable_sha"]+"^{tree}"))
        self.history.git("merge-base", "--is-ancestor", self.base["stable_sha"], self.target["stable_sha"])
        selection = select(self.history, self.base, self.target, self.cache, self.plan["vulns_git"])
        self.feed = selection["feed"]
        candidates = group_candidates(self.history, selection["candidates"])
        ids = sorted({cve for c in candidates for cve in c["cves"]})
        self.policy = self.client.request(self.api + "/debian-policy", dict(version=self.label if fixed else "", cves=ids))
        missing = sorted(set(self.policy.get("expected", [])) - set(ids))
        counts.update(scanned=selection["scanned"], present=selection["present"], candidates=len(candidates),
                      mapped=len(ids), missing=len(missing))
        eligible = set()
        for candidate in candidates:
            now = time.monotonic()
            self.title = candidate["title"] or candidate["fix"]
            channel, reason = policy(candidate, self.policy["decisions"])
            record = dict(title=self.title, fix=candidate["fix"], cves=candidate["cves"], channel=channel,
                          commits=candidate.get("commits", []), stage="filter", paths=[], candidate_id="", reason=reason)
            if channel in ("review", "skip"):
                record["result"] = "review" if channel == "review" else "skipped"
            else:
                self.try_candidate(candidate, record)
            counts[record["result"]] += 1
            if record["result"] == "passed":
                counts["single_passed"] += 1
                if record["channel"] == "release":
                    eligible.update(c for c in candidate["cves"] if self.policy["decisions"][c]["channel"] == "release")
            elif record["stage"] == "cumulative":
                counts["single_passed"] += 1
            if record.get("cached"):
                counts["cached"] += 1
            self.report(seconds=time.monotonic() - now, **record)
        counts["eligible"] = len(eligible)
        summary = dict(title=f'{self.plan["version"]} → {self.label}', result="summary", paths=[], candidate_id="",
                       counts=dict(counts), stage="summary", seconds=time.monotonic() - started, cves=missing[:100])
        self.report(**summary)
        self.driver.say(self.monitor, json.dumps(summary, ensure_ascii=False))
        return summary

    def try_candidate(self, candidate, rec):
        try:
            units, paths, diffs = prepare_units(self.history, candidate)
            rec["paths"] = paths[:64]
            decision, reason = classify(paths, diffs)
            if decision in ("skip", "review"):
                rec.update(result="skipped" if decision == "skip" else "review", reason=reason)
                return
            if decision == "trial":
                rec.update(channel="trial", reason=reason)
            preview = rec["channel"] == "prerelease"
            known = self.client.request(self.api + "/known" + ("?prerelease=true" if preview else "")) or {}
            active = known.get("active_patches") or []
            active_ids, active_data = self.driver.verified_active_patches(active)
            seen = set(known.get("commits") or [])
            live = {value for row in active for unit in row.get("debian_commit", {}).get("units", [])
                    for value in unit.values()}
            for unit in units:
                if unit["sha"] in seen or unit["sha256"] in seen:
                    if unit["sha"] == candidate["fix"]:
                        rec.update(result="skipped", reason="이미 처리한 수정")
                        return
                    require(any(value in live for value in unit.values()), "비활성 선행 커밋")
            for row in active:
                meta = row.get("debian_commit")
                if not meta:
                    require(not set(paths).intersection(self.driver._patch_paths(row["content"])),
                            "기존 파일 단위 패치와 경로가 겹침")
                elif candidate.get("mainline") and candidate["mainline"] == meta.get("mainline"):
                    raise ValueError("활성 백포트와 같은 상류 SHA, 내용 대조 필요")
            source = self.inputs["source"].resolve()
            for path in paths:
                file = source / path
                require(file.is_file() and file.resolve() == file, "대상 경로가 없거나 심볼릭 링크")
            standalone = materialize(self.history, self.base["ref"], units, diffs, [])[0]
            if len(units) > 1:
                # The fix can survive a later revert of one of its prerequisites.
                # Confirm the *net* bundle before offering it as an independent patch.
                self.history.git("read-tree", self.target["ref"])
                self.history.git("apply", "--cached", "--check", "-R", "-", data=standalone)
            delta, _, parents, required = materialize(self.history, self.base["ref"], units, diffs, active)
            revision = self.fixed["revision"] if self.fixed else self.target["stable_sha"]
            rec["candidate_id"] = revision + "/" + sha256(delta)
            if rec["candidate_id"] in seen:
                rec.update(result="skipped", reason="이미 처리한 패치")
                return
        except (ValueError, subprocess.CalledProcessError) as err:
            rec.update(result="review", reason=str(err))
            return
        if self.trials is None:
            compiler = self.driver.tool_env(self.plan, self.inputs)["CC"]
            self.trials = Trials(self.cache, environment(self.plan, self.inputs, compiler), self.build)
        # Do not compile a full baseline on a cache-only collection run.
        single = self.trials.cached([standalone])
        need_build = single is None or (not single and self.trials.cached(active_data + [delta]) is None)
        if need_build and self.baseline.usable(self.plan, self.inputs):
            if self.included is None:
                self.included = object_inputs(self.baseline.tree)
            if unbuilt(paths, self.baseline.tree, self.included):
                rec.update(result="skipped", reason="전체 기준 빌드에 대상 오브젝트 없음")
                return
        attempts = self.trials.attempts
        stage, error, conflicts = self.trials.run(standalone, delta, active, set(required) | set(parents.values()))
        rec.update(result="failed" if error else "passed", stage=stage, error=self.driver.trial_error_summary(error),
                   conflicts=conflicts[:64], cached=self.trials.attempts == attempts)
        if error or self.compare or rec["channel"] == "trial":
            return
        evidence = {k: self.target[k] for k in ("stable_tag", "stable_sha", "stable_signer")}
        evidence.update(fix=candidate["fix"], mainline=candidate.get("mainline", ""), base_tree=self.base["tree"],
                        target_tree=self.target["tree"], tracker=self.policy["tracker"], feed=self.feed,
                        units=[u for u in units if not any(v in live for v in u.values())], channel=rec["channel"])
        if parents:
            evidence["parents"] = parents
        if required:
            evidence["required"] = required
        patch = dict(commit=revision, fixed_release=self.fixed, title=self.title, cves=candidate["cves"],
                     content=delta.decode(), debian_commit=evidence)
        request = dict(expected_active=active_ids, reviewed_base=self.inputs["proof"], auto_pin=True,
                       prerelease=preview, patches=[patch])
        response = self.client.request(self.api + "/discovered", request)
        rec["job_id"] = response.get("job_id", 0)


def collect(driver, client, plan, proof, cache, work, monitor=None, *, fixed=None, fetch=True):
    driver.require_build_target(plan)
    require(plan["debian_collector"] in ("compare", "commits"), "commit collection disabled")
    if fixed is None:
        driver._fetch_packaging_git(plan)
        newer, latest = driver._discover_signed_releases(plan, cache, work, monitor)
        driver._report_latest_release(client, proof["track"], latest, monitor)
        # Use the newest signed tree as the upper bound, including later reverts.
        fixed = newer[-1] if newer else None
    preview = plan.get("prerelease_tag")
    if not fixed and not preview:
        return []
    inputs = prepare(plan, work / "commit-base", cache, fetch)
    require(inputs["proof"] == proof, "prepared base differs from installed receipt")
    collector = Collection(driver, client, plan, inputs, cache, work, monitor, fetch)
    results = []
    if fixed:
        results.append(collector.run(fixed, fetch))
    if preview and (not fixed or driver.newer_version("debian", stable_tag(fixed["version"])[1:], preview[1:])):
        results.append(collector.run(None, fetch))
    return results
