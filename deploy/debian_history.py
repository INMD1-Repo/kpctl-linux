"""Reconstruct Debian's kernel source history in a private Git object store."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

from native_inputs import digest, require

STABLE_URL = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git"


def stable_tag(version):
    match = re.fullmatch(r"(6\.1\.[0-9]+)-[0-9]+(?:[+~]deb12u[0-9]+)?", version)
    require(match, "invalid bookworm kernel version")
    return "v" + match[1]


def patch_message(name, data):
    # Never turn an arbitrary SHA in an email body or a Fixes line into a fix.
    header = re.split(rb"(?m)^(?:---(?: |$)|diff --git )", data, maxsplit=1)[0].decode("utf8", "replace")
    subject = re.search(r"(?im)^(?:Subject|Description):[ \t]*(.+)$", header)
    title = subject[1].strip() if subject else name
    lines = [title, "", "Debian-Patch: " + name, "Patch-SHA256: " + hashlib.sha256(data).hexdigest()]
    for match in re.finditer(r"(?im)^Origin:[ \t]*(?:(upstream|backport),[ \t]*)?"
                             r"(?:commit:|https?://(?:git\.kernel\.org/[^\s]*?(?:[/?=])|"
                             r"github\.com/torvalds/linux/commit/))([a-f0-9]{40})(?:\.patch)?[ \t]*$", header):
        kind = "backported" if (match[1] or "").lower() == "backport" else "cherry picked"
        lines.append(f"({kind} from commit {match[2].lower()})")
    return "\n".join(lines) + "\n"


def verified_tag(mirror, tag, keyring, fetch=False):
    require(re.fullmatch(r"v6\.1\.[0-9]+", tag), "invalid stable tag")
    require(keyring.is_absolute() and keyring.is_file(), "need a dedicated linux-stable signing keyring")
    ref = "refs/tags/" + tag
    command = ["git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", mirror]
    if fetch and subprocess.run([*command, "show-ref", "--verify", "--quiet", ref]).returncode == 1:
        origin = subprocess.check_output([*command, "remote", "get-url", "origin"], text=True).strip()
        require(origin == STABLE_URL, "missing stable tag and no official linux-stable origin")
        # Do not force or update existing refs. Always verify the fetched tag below.
        subprocess.run([*command, "fetch", "--no-tags", "--no-write-fetch-head", "--no-auto-maintenance",
                        STABLE_URL, f"{ref}:{ref}"], check=True,
                       env=dict(os.environ, GIT_ALLOW_PROTOCOL="https", GIT_TERMINAL_PROMPT="0"))
    raw = subprocess.check_output([*command, "cat-file", "tag", ref])
    body, marker, signature = raw.partition(b"-----BEGIN PGP SIGNATURE-----")
    match = re.match(rb"object ([a-f0-9]{40})\ntype commit\ntag ([^\n]+)\n", body)
    require(marker and match and match[2].decode() == tag, "wrong signed stable tag")
    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / "tag.asc"
        sig.write_bytes(marker + signature)
        status = subprocess.check_output(["gpgv", "--keyring", keyring, "--status-fd", "1", sig, "-"], input=body)
    signers = re.findall(rb"(?m)^\[GNUPG:\] VALIDSIG ([0-9A-F]{40}) ", status)
    require(len(signers) == 1, "ambiguous linux-stable signer")
    return dict(stable_tag=tag, stable_sha=match[1].decode(), stable_signer=signers[0].decode())


class History:
    def __init__(self, repo, mirror):
        self.repo = repo.resolve()
        require(mirror.is_absolute(), "stable_git must be an absolute path")
        objects = subprocess.check_output(["git", "-C", mirror, "rev-parse", "--path-format=absolute",
                                           "--git-path", "objects"], text=True).strip()
        require("\n" not in objects and Path(objects).is_dir(), "invalid stable object directory")
        self.env = dict(os.environ, LC_ALL="C", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                        GIT_ALLOW_PROTOCOL="", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
                        GIT_AUTHOR_NAME="kpctl", GIT_AUTHOR_EMAIL="source@kpctl.invalid",
                        GIT_COMMITTER_NAME="kpctl", GIT_COMMITTER_EMAIL="source@kpctl.invalid",
                        GIT_AUTHOR_DATE="@1000000000 +0000", GIT_COMMITTER_DATE="@1000000000 +0000")
        subprocess.run(["git", "init", "--bare", "-q", self.repo], env=self.env, check=True)
        (self.repo / "objects/info/alternates").write_text(objects + "\n")

    def git(self, *args, data=None, tree=None):
        command = ["git", "--git-dir", self.repo, "-c", "core.hooksPath=/dev/null"]
        if tree:
            command.extend(["--work-tree", tree])
        return subprocess.check_output([*command, *args], input=data, cwd=tree, env=self.env).decode().strip()

    def snapshot(self, tree):
        # Include ignored files, executable bits and link targets. Packaging
        # metadata is independently checked by native_inputs.extract_deb.
        self.git("read-tree", "--empty")
        self.git("add", "-f", "-A", "--", ".", ":(exclude)debian", ":(exclude).pc", tree=tree)
        return self.git("write-tree")

    def reconstruct(self, version, tag, original, source):
        require(stable_tag(version) == tag["stable_tag"], "wrong stable release")
        parent = tag["stable_sha"]
        target = self.snapshot(source)
        pristine = self.snapshot(original)
        # Only deletions may separate the verified tag and the signed orig.
        require(not self.git("diff", "--no-renames", "--diff-filter=d", "--name-only", parent, pristine),
                "unexpected non-DFSG original source change")
        parent = self.git("commit-tree", pristine, "-p", parent, data=b"Debian DFSG exclusions\n")
        patches = source / "debian/patches"
        series = []
        for row in (patches / "series").read_text().splitlines():
            fields = row.partition("#")[0].split()
            if not fields:
                continue
            require(fields[1:] in ([], ["-p1"]), "unsupported quilt options")
            series.append(fields[0])
        require(series and len(set(series)) == len(series) and
                series == (source / ".pc/applied-patches").read_text().splitlines(),
                "quilt series and dpkg-source disagree")
        for name in series:
            file = patches / name
            require(not Path(name).is_absolute() and ".." not in Path(name).parts and
                    file.resolve() == file and file.is_file(), "unsafe quilt path")
            data = file.read_bytes()
            self.git("apply", "--cached", "--whitespace=nowarn", "-p1", "-", data=data)
            tree = self.git("write-tree")
            parent = self.git("commit-tree", tree, "-p", parent, data=patch_message(name, data).encode())
        require(tree == target, "synthetic kernel tree differs from dpkg-source -x")
        ref = "refs/tags/kpctl/debian/" + version.replace("~", "_")
        self.git("update-ref", ref, parent)
        return dict(tag, ref=ref, tree=target, commit=parent)

    def release(self, plan, source, proof, cache, settings, fetch=False):
        version = plan["version"]
        tag = verified_tag(Path(settings["stable_git"]), stable_tag(version), Path(settings["stable_keyring"]), fetch)
        files = [f for f in (cache / plan["suite"]).rglob(f"linux_{version}.dsc")
                 if digest(f) == proof["source_sha256"]]
        require(len(files) == 1, "missing or ambiguous verified DSC")
        with tempfile.TemporaryDirectory(dir=self.repo.parent) as tmp:
            original = Path(tmp) / "pristine"
            subprocess.run(["dpkg-source", "--skip-patches", "-x", files[0], original], check=True,
                           stdout=subprocess.DEVNULL)
            return self.reconstruct(version, tag, original, source)
