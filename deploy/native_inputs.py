"""Verify and unpack one official AMD64 distribution kernel in a private directory."""
import datetime
import email.utils
import hashlib
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

SALSA = "https://salsa.debian.org/kernel-team/linux.git"
DEBIAN = {"12": ("bookworm", "6.1"), "13": ("trixie", "6.12")}
INDEX_PATHS = ("main/binary-amd64/Packages.xz", "main/source/Sources.xz")
SNAPSHOT_HOST = "snapshot.debian.org"
SNAPSHOT_BASE = f"https://{SNAPSHOT_HOST}"
KEYS = {
    "bookworm": {"B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8", "4D64FEC119C2029067D6E791F8D2585B8783D481"},
    "bookworm-security": {"05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0"},
    "trixie": {"04B54C3CDCA79751B16BC6B5225629DF75B188BD", "41587F7DB8C774BCCF131416762F67A0B2C39DE4"},
    "trixie-security": {"5E04A1E3223A19A20706E20F9904613D4CCE68C6"},
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, env={**os.environ, "LC_ALL": "C"}).decode().strip()


def digest(path):
    with path.open("rb") as f:
        h = hashlib.sha256()
        while block := f.read(1024 * 1024):
            h.update(block)
        return h.hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("unexpected archive redirect")


class SnapshotRedirect(urllib.request.HTTPRedirectHandler):
    """Allow only same-origin HTTPS redirects used by snapshot.debian.org."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        require(
            parsed.scheme == "https"
            and parsed.netloc == SNAPSHOT_HOST
            and parsed.path.startswith(("/archive/", "/file/")),
            "unexpected snapshot redirect",
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Archive:
    def __init__(self, cache, root, fetch, refresh=False, fallback_root=None, redirect_handler=None):
        # refresh: 최신 릴리스 탐색용. 아직 유효한 캐시 서명 메타데이터도 다시 받아 새 릴리스를 놓치지 않습니다.
        self.cache, self.root, self.fetch, self.refresh = cache, root, fetch, refresh and fetch
        self.fallback_root = fallback_root
        self.redirect_handler = redirect_handler

    def entry(self, name):
        require(re.fullmatch(r"[\w+~./-]+", name) and not name.startswith("/") and ".." not in name, "invalid archive path")
        return self.cache / name

    def authenticated(self, name, verify):
        """Publish the initial download or its replacement only after authentication."""
        path = self.entry(name)
        if path.exists() and not self.refresh:
            try:
                return path, verify(path)
            except (ValueError, OSError, subprocess.SubprocessError) as err:
                if not self.fetch:
                    raise ValueError(f"{name}: {err}; retry with --fetch or a fresh --cache generation") from err
        require(self.fetch, f"missing signed archive input: {path}; use --fetch or populate a fresh --cache generation")
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            try:
                fresh = Archive(Path(tmp), self.root, True, redirect_handler=self.redirect_handler).file(name)
                result = verify(fresh)
            except (ValueError, OSError, subprocess.SubprocessError) as err:
                raise ValueError(f"{name}: fresh archive input rejected: {err}; check the official archive and --cache generation") from err
            os.replace(fresh, path)
            return path, result

    def file(self, name, checksum=None):
        path = self.entry(name)
        mismatch = f"SHA256 mismatch: {name}; check --cache generation and retry with --fetch"
        if path.exists():
            if not checksum or digest(path) == checksum:
                return path
            require(self.fetch, mismatch)
        else:
            require(self.fetch, f"missing signed archive input: {path}")

        path.parent.mkdir(parents=True, exist_ok=True)
        sources = [(self.root, self.redirect_handler or NoRedirect)]
        if self.fallback_root and checksum:
            sources.append((self.fallback_root, SnapshotRedirect))
        last_err = None
        for idx, (root, handler) in enumerate(sources):
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
                try:
                    with urllib.request.build_opener(handler).open(f"{root}/{name}", timeout=90) as stream:
                        shutil.copyfileobj(stream, f)
                    f.close()
                    if checksum:
                        require(digest(Path(f.name)) == checksum, mismatch)
                    os.replace(f.name, path)
                    return path
                except urllib.error.URLError as err:
                    last_err = err
                    if idx + 1 == len(sources):
                        raise
                finally:
                    Path(f.name).unlink(missing_ok=True)
        raise last_err


def paragraphs(text):
    for chunk in text.strip().split("\n\n"):
        fields = {}
        for line in chunk.splitlines():
            if line.startswith((" ", "\t")):
                fields[key] += "\n" + line.strip()
            elif ": " in line or line.endswith(":"):
                key, value = line.split(":", 1)
                require(key not in fields, "duplicate control field " + key)
                fields[key] = value.strip()
        yield fields


def one(items, description):
    matches = list(items)
    require(len(matches) == 1, f"expected one {description}, found {len(matches)}")
    return matches[0]


def git(plan, *args):
    # Keep partial clones offline too. Missing objects must be fetched explicitly
    # into the trusted checkout before starting a package preparation.
    env = {**os.environ, "LC_ALL": "C", "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.check_output(["git", "--no-replace-objects", "-C", plan["git"], *args], env=env).decode().strip()


def pin(plan, remote, branch, tag):
    rev = plan["revision"]
    require(re.fullmatch("[a-f0-9]{40}", rev), "need immutable packaging commit")
    require(git(plan, "remote", "get-url", "origin") == remote, "wrong packaging Git origin")
    require(git(plan, "rev-parse", f"refs/tags/{tag}^{{commit}}") == rev, "release tag revision mismatch")
    git(plan, "merge-base", "--is-ancestor", rev, "refs/remotes/origin/" + branch)


def signed_indices(plan, archive, suite, work, allow_expired=False):
    def metadata(release):
        verified = work / "Release"
        verified.unlink(missing_ok=True)
        status = run("gpgv", "--keyring", Path(plan["keyring"]).resolve(), "--status-fd", "1", "--output", verified, release)
        fprs = {line.split()[-1] for line in status.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")}
        signer = one(sorted(fprs & KEYS[suite])[:1], "Debian suite signing fingerprint")
        meta = next(paragraphs(verified.read_text()))
        require(meta["Codename"] == suite and meta["Origin"] == "Debian", "wrong signed release")
        require(not suite.endswith("-security") or "Valid-Until" in meta, "signed security Release lacks expiration")
        if not allow_expired and "Valid-Until" in meta:
            require(email.utils.parsedate_to_datetime(meta["Valid-Until"]) >= datetime.datetime.now(datetime.timezone.utc), "signed Release expired")
        hashes = {p: h for h, _, p in (line.split() for line in meta["SHA256"].splitlines() if line)}
        return signer, hashes
    _, (signer, hashes) = archive.authenticated(f"dists/{suite}/InRelease", metadata)
    indices = []
    for path in INDEX_PATHS:
        data = archive.file(f"dists/{suite}/{path}", hashes[path])
        indices.append(lzma.open(data, "rt", encoding="utf8").read())
    return signer, indices


def pin_path(cache, suite, version):
    require(
        re.fullmatch(r"[\w.+~-]+", version) and ".." not in version and "/" not in version and "\\" not in version,
        "invalid archive version",
    )
    return cache / suite / "pinned" / version


def _snapshot_url_re(archive_name):
    return re.compile(rf"^{re.escape(SNAPSHOT_BASE)}/archive/{re.escape(archive_name)}/\d{{8}}T\d{{6}}Z$")


def read_snapshot_url(pin_dir, suite):
    archive_name = "debian-security" if suite.endswith("-security") else "debian"
    marker = pin_dir / "snapshot.txt"
    if not marker.is_file():
        return None
    url = marker.read_text().strip()
    return url if _snapshot_url_re(archive_name).fullmatch(url) else None


def save_pin(src_root, pin_dir, suite, snapshot_root=None):
    """Atomically copy verified index files into a per-version immutable pin directory."""
    pin_dir.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(dir=pin_dir.parent))
    backup = None
    try:
        for rel in (f"dists/{suite}/InRelease", *(f"dists/{suite}/{p}" for p in INDEX_PATHS)):
            dst = tmp_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_root / rel, dst)
        if snapshot_root is not None:
            archive_name = "debian-security" if suite.endswith("-security") else "debian"
            require(_snapshot_url_re(archive_name).fullmatch(snapshot_root), "invalid snapshot URL")
            (tmp_dir / "snapshot.txt").write_text(snapshot_root + "\n")
        if pin_dir.exists():
            backup = tmp_dir.parent / (tmp_dir.name + ".old")
            os.replace(pin_dir, backup)
        os.replace(tmp_dir, pin_dir)
        tmp_dir = None
    except Exception:
        if backup is not None and backup.exists() and not pin_dir.exists():
            os.replace(backup, pin_dir)
        raise
    finally:
        if tmp_dir is not None and tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        if backup is not None and backup.exists():
            shutil.rmtree(backup)


def select_entries(packages, sources, version, abi, source_only=False):
    source = one(
        (p for p in paragraphs(sources) if p.get("Package") == "linux" and p["Version"] == version),
        "signed linux source",
    )
    require(source["Format"] == "3.0 (quilt)", "unsupported source package format")
    needed = tuple(sorted(("linux-image-" + abi, "linux-headers-" + abi, "linux-image-" + abi + "-dbg")))
    entries = {name: [] for name in needed}
    for p in paragraphs(packages):
        if p.get("Package") in entries and p["Version"] == version and p["Architecture"] == "amd64":
            entries[p["Package"]].append(p)
    image = one(entries["linux-image-" + abi], "signed image index entry")
    require(
        image.get("Built-Using") == f"linux (= {version})" and image["Source"].split()[0] == "linux-signed-amd64",
        "signed image does not refer to selected linux source",
    )
    complete = all(len(entries[name]) == 1 for name in needed) and all(
        entries[name][0].get("Source", "").split()[0:1] == ["linux"]
        for name in needed
        if name != image["Package"]
    )
    selected = {}
    if not source_only:
        for name in needed:
            p = one(entries[name], name)
            if name != image["Package"]:
                require(p["Source"].split()[0] == "linux", f"{name} source mismatch")
            selected[name] = p
    return source, image, selected, complete


def snapshot_timestamps(version, archive_name):
    """Collect candidate snapshot.debian.org timestamps for a Debian kernel release.

    linux-signed-amd64 is published after linux and uses '+' before the Debian revision
    (for example, linux 6.1.192-3 corresponds to linux-signed-amd64 6.1.192+3), so we
    prefer timestamps from linux-signed-amd64 before falling back to linux.
    """
    pages = []
    if "-" in version:
        signed_version = "+".join(version.rsplit("-", 1))
        pages.append(f"{SNAPSHOT_BASE}/package/linux-signed-amd64/{urllib.parse.quote(signed_version, safe='')}/")
    pages.append(f"{SNAPSHOT_BASE}/package/linux/{urllib.parse.quote(version, safe='')}/")
    pattern = re.compile(rf"/archive/{re.escape(archive_name)}/(\d{{8}}T\d{{6}}Z)/")
    opener = urllib.request.build_opener(SnapshotRedirect)
    candidates = []
    seen = set()
    for page in pages:
        try:
            with opener.open(page, timeout=90) as stream:
                html = stream.read().decode("utf-8", errors="replace")
        except urllib.error.URLError:
            continue
        for ts in sorted(set(pattern.findall(html)), reverse=True):
            if ts not in seen:
                seen.add(ts)
                candidates.append(ts)
    return candidates


def recover_snapshot(plan, suite, pin_dir, work, version, abi, source_only):
    archive_name = "debian-security" if suite.endswith("-security") else "debian"
    pin_dir.parent.mkdir(parents=True, exist_ok=True)
    for ts in snapshot_timestamps(version, archive_name)[:5]:
        snapshot_root = f"{SNAPSHOT_BASE}/archive/{archive_name}/{ts}"
        with tempfile.TemporaryDirectory(dir=pin_dir.parent) as tmp:
            temp_archive = Archive(Path(tmp), snapshot_root, True, redirect_handler=SnapshotRedirect)
            try:
                signer, (packages, sources) = signed_indices(plan, temp_archive, suite, work, allow_expired=True)
                source, image, selected, complete = select_entries(packages, sources, version, abi, source_only)
            except (ValueError, urllib.error.URLError, OSError, subprocess.SubprocessError):
                continue
            if complete:
                save_pin(Path(tmp), pin_dir, suite, snapshot_root=snapshot_root)
            return signer, source, image, selected, snapshot_root
    return None


def resolve_indices(plan, archive, suite, cache, work, version, abi, fetch, source_only):
    signer, (packages, sources) = signed_indices(plan, archive, suite, work)
    try:
        source, image, selected, complete = select_entries(packages, sources, version, abi, source_only)
    except ValueError as live_err:
        pin_dir = pin_path(cache, suite, version)
        if pin_dir.is_dir():
            try:
                p_signer, (p_packages, p_sources) = signed_indices(
                    plan, Archive(pin_dir, "", False), suite, work, allow_expired=True
                )
                p_source, p_image, p_selected, _ = select_entries(p_packages, p_sources, version, abi, source_only)
            except (ValueError, OSError, subprocess.SubprocessError):
                pass
            else:
                return p_signer, p_source, p_image, p_selected, read_snapshot_url(pin_dir, suite)
        if fetch:
            recovered = recover_snapshot(plan, suite, pin_dir, work, version, abi, source_only)
            if recovered is not None:
                return recovered
        raise live_err
    if complete:
        pin_dir = pin_path(cache, suite, version)
        if not pin_dir.exists():
            save_pin(cache / suite, pin_dir, suite)
    return signer, source, image, selected, None


def git_blob(path):
    data = path.read_bytes()
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def extract_deb(plan, work, cache, fetch, source_only):
    suite, line = DEBIAN[plan["release"]]
    require(plan["suite"] in (suite, suite + "-security"), "unsupported Debian suite")
    suite = plan["suite"]
    version, abi, rev = plan["version"], plan["abi"], plan["revision"]
    security = suite.endswith("-security")
    live_root = "https://security.debian.org/debian-security" if security else "https://deb.debian.org/debian"
    archive = Archive(cache / suite, live_root, fetch)
    pin(plan, SALSA, f"debian/{line}/{suite}", "debian/" + version.replace("~", "_"))
    signer, source, image, selected, snapshot_root = resolve_indices(
        plan, archive, suite, cache, work, version, abi, fetch, source_only
    )
    pkg_archive = Archive(cache / suite, live_root, fetch, fallback_root=snapshot_root)
    files = []
    for row in source["Checksums-Sha256"].strip().splitlines():
        sha, size, name = row.split()
        files.append(pkg_archive.file(source["Directory"] + "/" + name, sha))
    dsc = one((p for p in files if p.suffix == ".dsc"), "DSC")
    tree = work / "source"
    subprocess.run(["dpkg-source", "-x", dsc, tree], check=True, stdout=subprocess.DEVNULL)
    tracked = set()
    for row in git(plan, "ls-tree", "-r", rev, "debian/patches", "debian/changelog").splitlines():
        mode, kind, blob, path = row.split(None, 3)
        tracked.add(path)
        require(mode in ("100644", "100755") and not (tree / path).is_symlink()
                and git_blob(tree / path) == blob, f"DSC and Git differ: {path}")
    shipped = {"debian/changelog"} | {str(p.relative_to(tree)) for p in (tree/"debian/patches").rglob("*") if p.is_file()}
    require(shipped == tracked, "DSC patch inventory differs from Git")
    require((tree / ".pc/applied-patches").is_file(), "quilt patches not applied")
    proof = {"source_sha256": digest(dsc), "package_sha256": image["SHA256"], "signer": signer}
    if source_only:
        return tree, proof
    root = work / "packages"
    for name in sorted(selected):
        p = selected[name]
        pkg = pkg_archive.file(p["Filename"], p["SHA256"])
        subprocess.run(["dpkg-deb", "-x", pkg, root], check=True)
    debug = one(root.glob(f"usr/lib/debug/boot/vmlinux-{abi}"), "Debian vmlinux")
    headers = root / "usr/src" / ("linux-headers-" + abi)
    return tree, proof, root, debug, headers / ".config", headers / "Module.symvers"


def native_environment(plan):
    info = {k: v.strip('"') for k, v in (l.split("=", 1) for l in Path("/etc/os-release").read_text().splitlines() if "=" in l)}
    require(plan["distro"] == "debian" and plan["release"] in DEBIAN, "unsupported distribution or release")
    require(info.get("VERSION_CODENAME") == DEBIAN[plan["release"]][0], "use the matching Debian stable codename")
    require(info.get("ID") == plan["distro"] and info["VERSION_ID"].split(".")[0] == plan["release"] and os.uname().machine == "x86_64", "use a trusted matching AMD64 distribution build environment")


def public_module_cert(debug, dest):
    # The vendor's certs/system_certificates.S places the public module cert
    # between these symbols in the signed build's unstripped vmlinux.
    wanted = {"__module_cert_start", "__module_cert_end", "module_cert_size"}
    symbols = {}
    for line in run("readelf", "-Ws", debug).splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[-1] in wanted:
            require(fields[-1] not in symbols, "duplicate built-in module certificate symbol")
            symbols[fields[-1]] = (int(fields[1], 16), fields[6])
    require(symbols.keys() == wanted, "signed vmlinux lacks module certificate symbols")
    start, index = symbols["__module_cert_start"]
    end, end_index = symbols["__module_cert_end"]
    size_addr, size_index = symbols["module_cert_size"]
    require(index == end_index == size_index and index.isdecimal() and 0 < end - start <= 65536,
            "invalid built-in module certificate bounds")
    section = re.search(r"^\s*\[\s*"+index+r"\]\s+\S+\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\b",
                        run("readelf", "-SW", debug), re.M)
    require(section, "missing file-backed module certificate section")
    address, offset, length = (int(x, 16) for x in section.groups())
    require(address <= start < end <= address + length and address <= size_addr <= address + length - 8,
            "module certificate is outside its signed ELF section")
    with debug.open("rb") as f:
        f.seek(offset + size_addr - address)
        require(int.from_bytes(f.read(8), "little") == end - start, "wrong module certificate length")
        f.seek(offset + start - address)
        der = f.read(end - start)
    dest.parent.mkdir(parents=True, exist_ok=True)
    pem = subprocess.check_output(["openssl", "x509", "-inform", "DER", "-outform", "PEM"], input=der)
    require(subprocess.check_output(["openssl", "x509", "-outform", "DER"], input=pem) == der,
            "public certificate round-trip mismatch")
    # Rewriting identical bytes would make kbuild rebuild certs/ and relink vmlinux.
    if not (dest.is_file() and dest.read_bytes() == pem):
        dest.write_bytes(pem)


def discover(plan, cache, work, fetch):
    """Resolve archived image versions to released package commits, without a preselected revision."""
    distro, rel, suite = (plan[k] for k in ("distro", "release", "suite"))
    require(distro == "debian" and rel in DEBIAN, "unsupported distribution or release")
    stable, series = DEBIAN[rel]
    require(suite in (stable, stable + "-security"), "unsupported Debian archive")
    remote = "https://security.debian.org/debian-security" if suite.endswith("-security") else "https://deb.debian.org/debian"
    _, (packages, sources) = signed_indices(plan, Archive(cache / suite, remote, fetch, refresh=True), suite, work)
    versions = {p["Version"] for p in paragraphs(sources) if p.get("Package") == "linux"}
    for entry in paragraphs(packages):
        ver = entry.get("Version", "")
        name = entry.get("Package", "")
        if not (ver in versions and name.startswith("linux-image-" + series + ".") and name.endswith("-amd64")
                and entry.get("Architecture") == "amd64" and entry.get("Source","").split(" ")[0] == "linux-signed-amd64"
                and entry.get("Built-Using") == f"linux (= {ver})"):
            continue
        abi = name.removeprefix("linux-image-")
        pattern = r"6\.1\.0-\d+-amd64" if rel == "12" else r"6\.12\.\d+\+deb13(?:\.\d+)?-amd64"
        if not re.fullmatch(pattern, abi):
            continue
        tag = "debian/" + ver.replace("~", "_")
        try:
            rev = git(plan, "rev-parse", f"refs/tags/{tag}^{{commit}}")
            released = dict(plan, revision=rev, abi=abi, version=ver)
            pin(released, SALSA, f"debian/{series}/{suite}", tag)
        except subprocess.CalledProcessError:
            print(f"missing release tag or ancestry: {tag}", file=sys.stderr)
            continue
        yield released


def image_build_id(source, image, work):
    with tempfile.NamedTemporaryFile(dir=work) as elf:
        subprocess.run(["sh", source / "scripts/extract-vmlinux", image], stdout=elf, check=True)
        elf.flush()
        return one(re.findall(r"Build ID: ([0-9a-f]{40})\b", run("readelf", "-n", elf.name)), "packaged kernel build ID")


def prepare(plan, work, cache, fetch=False, source_only=False):
    work.mkdir(mode=0o700)
    rel, distro, abi, version = (plan[k] for k in ("release", "distro", "abi", "version"))
    patterns = {("debian", "12"): r"6\.1\.0-[0-9]+-amd64", ("debian", "13"): r"6\.12\.[0-9]+\+deb13(?:\.[0-9]+)?-amd64"}
    require(re.fullmatch(patterns.get((distro, rel), r"(?!)"), abi), "unsupported distribution/release/ABI")
    require(re.fullmatch(re.escape(DEBIAN[rel][1]) + rf"\.[0-9]+-[0-9]+(?:[+~]deb{rel}u[0-9]+)?", version), "invalid Debian version")
    require(rel != "13" or abi.split("+")[0] == version.split("-")[0], "Debian ABI and source release mismatch")
    result = extract_deb(plan, work, cache, fetch, source_only)
    source, proof = result[:2]
    proof["revision"] = plan["revision"]
    if source_only:
        return source, proof
    _, _, root, debug, config, symvers = result
    # Work around readelf flooding stdout with other kernel notes.
    out = run("readelf", "-n", debug)
    buildid = one(re.findall(r"Build ID: ([0-9a-f]{40})\b", out), "GNU kernel build ID")
    image = root / "boot" / ("vmlinuz-" + abi)
    require(image_build_id(source, image, work) == buildid, "image and debug package build IDs differ")
    require("CONFIG_LIVEPATCH=y" in config.read_text().splitlines(), f"{abi}: official CONFIG_LIVEPATCH is disabled")
    require(symvers.stat().st_size > 0 and ".debug_info" in run("readelf", "-SW", debug), "missing Module.symvers or unstripped DWARF")
    track = "__".join(("native", distro, rel, "amd64", abi, version.replace("~", "_t"), buildid))
    proof["track"] = track
    ref = next((f for f in root.rglob("*.ko*") if re.search(r"\.ko(?:\.(?:xz|zst|gz))?$", f.name) and f.is_file() and not f.is_symlink()), None)
    require(ref is not None, "no official reference module")
    return dict(source=source, proof=proof, config=config, symvers=symvers, debug=debug, reference=ref)
