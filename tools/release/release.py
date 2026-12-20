#!/usr/bin/env python3
"""The release tool of nim-hsm: one program for every step, so that the Dockerfile, the workflow and a person run the same code.

  check-clean                       the tree has no change and no untracked file (the first step of a release)
  deps DIR                          the pinned sources of the dependencies (git, by commit) into DIR/<name>
  toolchain DIR                     the pinned Nim compiler (/opt/nim of the pinned image, by digest) into DIR
  pins                              the Dockerfiles name the same Nim image as tools/release/pins.json
  build --out FILE --version V --commit C --deps DIR --nim DIR
                                    the one command line that makes the program, for the image and for the archive
  archive --bin FILE --version V --date D --out DIR
                                    nimhsm_<V>_linux_amd64.tar.gz (the same bytes every time)
  sbom --version V --commit C --date D --out FILE
                                    the bill of materials (CycloneDX 1.5, JSON) from tools/release/pins.json
  nfpm DIR                          the pinned nfpm into DIR
  package --bin FILE --version V --date D --out DIR --nfpm DIR
                                    the deb and the rpm
  sums DIR                          SHA256SUMS for the files of DIR
  rootfs --out DIR                  the OpenSC PKCS#11 module and the libraries it needs, with their paths (image build)
  test                              the unit tests with the pinned compiler and sources (CI)
  repro                             two builds from nothing give the same file (CI, on every change)
  release --tag vX.Y.Z              everything that is attached to a release (two builds from nothing, the archive, deb, rpm, SBOM, sums)
  image --version X.Y.Z [--push]    the container image of the release
  same A B                          two files have the same SHA-256
  verify --dist DIR --repo OWNER/REPO [--bundle FILE] [--image REF]
                                    checks what a release job made: the signature of SHA256SUMS (cosign), the provenance of every file
                                    listed in it (gh attestation verify, against the bundle that goes into the release), and the image
  notes --version X.Y.Z --out FILE  the section of CHANGELOG.md of that version, for the text of the release
  copy SRC DST                      copies a file (the provenance bundle into dist/)

The date D is the date of the commit (never the time of the build), as seconds since the epoch (`git log -1 --format=%ct`).
No shell is used: a program is started with an argument list.
"""
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
PINS = json.loads((ROOT / "tools/release/pins.json").read_text())


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def extract(t, member, dest):
    """tarfile's extraction filter is not in the Python of Debian 12 (3.11.2): the same checks by hand. A name that leaves DEST, a device and a link that leaves DEST are refused."""
    dest = pathlib.Path(dest).resolve()
    target = (dest / member.name).resolve()
    if target != dest and dest not in target.parents:
        sys.exit("release.py: %s leaves the folder" % member.name)
    if member.isdev():
        sys.exit("release.py: %s is a device" % member.name)
    if member.issym() or member.islnk():
        link = (target.parent / member.linkname) if member.issym() else (dest / member.linkname)
        link = link.resolve()
        if link != dest and dest not in link.parents:
            sys.exit("release.py: the link %s leaves the folder" % member.name)
    t.extract(member, dest)


def run(args, **kw):
    print("+", " ".join(str(a) for a in args), flush=True)
    subprocess.run([str(a) for a in args], check=True, **kw)


def need(value, name):
    if not value:
        sys.exit("release.py: %s must not be empty" % name)
    return value


def download(url, sha, dest):
    # nim-lang.org refuses the default user agent of urllib (HTTP 403)
    req = urllib.request.Request(url, headers={"User-Agent": "release.py"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        sys.exit("release.py: %s has SHA-256 %s, the pin says %s" % (url, got, sha))
    dest.write_bytes(data)


def check_clean(_):
    out = subprocess.run(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    if out.strip():
        sys.exit("release.py: the tree is not clean, a release is built from a clean tree:\n" + out)
    print("the tree is clean")


def git_out(args):
    return subprocess.run(["git"] + [str(x) for x in args], check=True, capture_output=True).stdout


def submodules(tmp, commit):
    """(path, url, commit) of the submodules that the commit names: the commit of a path is in the tree (a gitlink), its url is in .gitmodules."""
    try:
        text = git_out(["-C", tmp, "show", commit + ":.gitmodules"]).decode()
    except subprocess.CalledProcessError:
        return []
    urls, path, cur = {}, None, None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[submodule"):
            cur = {}
        elif "=" in line and cur is not None:
            k, v = [x.strip() for x in line.split("=", 1)]
            cur[k] = v
            if "path" in cur and "url" in cur:
                urls[cur["path"]] = cur["url"]
    out = []
    for line in git_out(["-C", tmp, "ls-tree", "-r", commit]).decode().splitlines():
        meta, name = line.split("\t", 1)
        mode, kind, sha = meta.split()
        if mode == "160000":
            if name not in urls:
                sys.exit("release.py: the submodule %s has no url in .gitmodules" % name)
            out.append((name, urls[name], sha))
    return out


SUBMODULES = {}   # the commits of the submodules that fetch_tree took (path -> commit), to check what pins.json says is bundled


def fetch_tree(url, commit, target, work):
    """The files of COMMIT of URL (git archive, so no .git) into TARGET, with the submodules it names, by their commits."""
    tmp = work / ("fetch-%s" % commit[:12])
    if tmp.exists():
        shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    run(["git", "-C", tmp, "init", "-q"])
    run(["git", "-C", tmp, "fetch", "-q", "--depth", "1", "--", url, commit])
    got = git_out(["-C", tmp, "rev-parse", "FETCH_HEAD"]).decode().strip()
    if got != commit:
        sys.exit("release.py: %s fetched %s, the pin says %s" % (url, got, commit))
    target.mkdir(parents=True, exist_ok=True)
    arc = git_out(["-C", tmp, "archive", "--format=tar", commit])
    with tarfile.open(fileobj=io.BytesIO(arc)) as t:
        for m in t.getmembers():
            extract(t, m, target)
    for name, surl, scommit in submodules(tmp, commit):
        SUBMODULES[str(target / name)] = scommit
        fetch_tree(surl, scommit, target / name, work)
    shutil.rmtree(tmp)


def deps(a):
    dest = pathlib.Path(need(a.dir, "DIR"))
    dest.mkdir(parents=True, exist_ok=True)
    for d in PINS["deps"]:
        target = dest / d["name"]
        stamp = target / ".commit"
        if stamp.exists() and stamp.read_text().strip() == d["commit"]:
            continue
        if target.exists():
            shutil.rmtree(target)
        fetch_tree(d["url"], d["commit"], target, dest)
        stamp.write_text(d["commit"] + "\n")
        print("%s %s" % (d["name"], d["commit"]))
    check_bundled(dest)


def check_bundled(dest):
    """What pins.json lists as bundled (it goes into the bill of materials) is what the fetched sources hold: the commit of a submodule, or a line of a file."""
    for b in PINS.get("bundled", []):
        if "submodule" in b:
            got = SUBMODULES.get(str(dest / b["in"] / b["submodule"]))
            if got is None:
                if (dest / b["in"] / ".commit").exists():   # taken from an earlier run (the stamp matched): the sources are not fetched again
                    continue
                sys.exit("release.py: %s: the submodule %s was not fetched" % (b["name"], b["submodule"]))
            if got != b["commit"]:
                sys.exit("release.py: %s: pins.json says %s, the sources hold %s" % (b["name"], b["commit"], got))
        elif "file" in b:
            text = (dest / b["in"] / b["file"]).read_text()
            if b["commit"] not in text or b["version"] not in text:
                sys.exit("release.py: %s: %s does not name %s %s" % (b["name"], b["file"], b["version"], b["commit"]))


def toolchain(a):
    """The pinned Nim compiler: /opt/nim of the pinned image, copied into DIR (the Dockerfiles take it with COPY --from)."""
    dest = pathlib.Path(need(a.dir, "DIR"))
    if (dest / "bin/nim").exists():
        return
    dest.mkdir(parents=True, exist_ok=True)
    n = PINS["nim"]
    cid = subprocess.run(["docker", "create", "--", n["image"]], check=True, capture_output=True, text=True).stdout.strip()
    need(cid, "the id of the container")
    try:
        run(["docker", "cp", "--", cid + ":/opt/nim/.", dest])
    finally:
        subprocess.run(["docker", "rm", "--", cid], check=True, capture_output=True)
    if not (dest / "bin/nim").exists():
        sys.exit("release.py: the image %s has no /opt/nim/bin/nim" % n["image"])
    print("nim", n["version"])


def pins_check(_):
    """The Dockerfiles that take Nim from an image name the image of tools/release/pins.json (Dependabot moves one without the other)."""
    want = "FROM %s AS nim" % PINS["nim"]["image"]
    bad = []
    for f in ("Dockerfile", ".clusterfuzzlite/Dockerfile"):
        if want not in (ROOT / f).read_text().splitlines():
            bad.append(f)
    if bad:
        sys.exit("release.py: %s: no line `%s`" % (", ".join(bad), want))
    print("the Nim image is the same in pins.json and the Dockerfiles")


# the compiler warnings that are errors in every build (Nim has no switch for all of them, only one by name); a name the
# compiler does not know fails the build, so the list cannot rot in silence. A new warning of the compiler that is not
# in the list is shown by the build and has to be added here: docs/building.md
WARNINGS_AS_ERRORS = ["UnusedImport", "Deprecated", "UnreachableCode", "UnreachableElse", "ResultShadowed", "CaseTransition",
                      "CycleCreated", "TypelessParam", "BareExcept", "ObservableStores", "UnsafeDefault", "UnsafeSetLen",
                      "UseBase", "GcUnsafe", "EachIdentIsTuple", "StmtListLambda", "ImplicitTemplateRedefinition",
                      "IgnoredSymbolInjection", "Uninit", "UnknownMagic", "RedefinitionOfLabel", "SmallLshouldNotBeUsed"]


def build(a):
    out = pathlib.Path(need(a.out, "--out")).resolve()
    version = need(a.version, "--version")
    commit = need(a.commit, "--commit")
    depsdir = pathlib.Path(need(a.deps, "--deps")).resolve()
    nimdir = pathlib.Path(need(a.nim, "--nim")).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    cache = pathlib.Path(need(a.cache, "--cache")).resolve()
    if cache.exists():
        shutil.rmtree(cache)
    env = dict(os.environ)
    env["NIMHSM_DEPS"] = str(depsdir)
    env["PATH"] = str(nimdir / "bin") + os.pathsep + env["PATH"]
    env["SOURCE_DATE_EPOCH"] = "0"
    # one command line for every build; -ffile-prefix-map keeps the build folder out of the program; the stamp of the VCS is not used
    run(["nim", "c", "--hints:off", "--noNimblePath", "-d:release", "-d:nimhsmVersion=" + version, "-d:nimhsmCommit=" + commit,
         *["--warningAsError:%s:on" % w for w in WARNINGS_AS_ERRORS],
         "--nimcache:" + str(cache),
         "--passC:-ffile-prefix-map=%s=/src" % ROOT, "--passC:-ffile-prefix-map=%s=/deps" % depsdir, "--passC:-fPIE", "--passC:-fno-ident",
         "--passL:-pie", "--passL:-s", "--passL:-Wl,-z,relro,-z,now,--build-id=none",
         "-o:" + str(out), str(ROOT / "src/nimhsm.nim")], cwd=ROOT, env=env)
    print("%s  %s" % (sha256(out), out))


def tarinfo(name, size, mode, mtime):
    ti = tarfile.TarInfo(name)
    ti.size, ti.mode, ti.mtime = size, mode, mtime
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    return ti


def archive(a):
    version = need(a.version, "--version")
    mtime = int(need(a.date, "--date"))
    out = pathlib.Path(need(a.out, "--out"))
    out.mkdir(parents=True, exist_ok=True)
    top = "nimhsm_%s_linux_amd64" % version
    files = [("nimhsm", pathlib.Path(a.bin), 0o755)]
    for name in ("LICENSE", "README.md", "CHANGELOG.md"):
        if (ROOT / name).exists():
            files.append((name, ROOT / name, 0o644))
    for p in sorted((ROOT / "deploy").glob("*.yaml")):
        files.append(("deploy/" + p.name, p, 0o644))
    for name, rel in (("packaging/nimhsm.service", "nimhsm.service"),):
        files.append(("deploy/" + rel, ROOT / name, 0o644))
    path = out / (top + ".tar.gz")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, src, mode in files:
            data = src.read_bytes()
            t.addfile(tarinfo(top + "/" + name, len(data), mode, mtime), io.BytesIO(data))
    with open(path, "wb") as f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0, compresslevel=9) as g:
            g.write(raw.getvalue())
    print("%s  %s" % (sha256(path), path))


def sbom(a):
    version = need(a.version, "--version")
    commit = need(a.commit, "--commit")
    stamp = datetime.datetime.fromtimestamp(int(need(a.date, "--date")), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    comps = []
    for d in PINS["deps"]:
        comps.append({"type": "library", "bom-ref": "pkg:generic/%s@%s" % (d["name"], d["commit"]), "name": d["name"], "version": d["commit"],
                      "purl": "pkg:github/%s@%s" % (d["url"].split("github.com/")[1], d["commit"]),
                      "licenses": [{"expression": d["license"]}],
                      "externalReferences": [{"type": "vcs", "url": d["url"]}],
                      "properties": [{"name": "ref", "value": d.get("ref", "")}]})
    for b in PINS.get("bundled", []):
        comps.append({"type": "library", "bom-ref": "pkg:generic/%s@%s" % (b["name"], b["commit"]), "name": b["name"],
                      "version": b.get("version", b["commit"]),
                      "purl": "pkg:github/%s@%s" % (b["url"].split("github.com/")[1], b["commit"]),
                      "licenses": [{"expression": b["license"]}],
                      "externalReferences": [{"type": "vcs", "url": b["url"]}],
                      "description": b.get("note", ""),
                      "properties": [{"name": "commit", "value": b["commit"]}, {"name": "bundled-in", "value": b["in"]}]})
    comps.append({"type": "library", "bom-ref": "pkg:generic/glibc", "name": "glibc", "description": "linked dynamically from the system (the build image is the pinned Debian)",
                  "licenses": [{"expression": "LGPL-2.1-or-later"}]})
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/zystem/nim-hsm@" + commit)),
        "metadata": {
            "timestamp": stamp,
            "tools": {"components": [{"type": "application", "name": "tools/release/release.py"}]},
            "component": {"type": "application", "bom-ref": "nimhsm", "name": "nimhsm", "version": version,
                          "licenses": [{"license": {"id": "MIT"}}],
                          "externalReferences": [{"type": "vcs", "url": "https://github.com/zystem/nim-hsm"}],
                          "properties": [{"name": "commit", "value": commit}]},
        },
        "components": comps,
        "dependencies": [{"ref": "nimhsm", "dependsOn": [c["bom-ref"] for c in comps]}],
    }
    out = pathlib.Path(need(a.out, "--out"))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(out)


def nfpm(a):
    dest = pathlib.Path(need(a.dir, "DIR"))
    if (dest / "nfpm").exists():
        return
    dest.mkdir(parents=True, exist_ok=True)
    n = PINS["nfpm"]
    tmp = dest / "nfpm.tar.gz"
    download(n["url"], n["sha256"], tmp)
    with tarfile.open(tmp) as t:
        extract(t, t.getmember("nfpm"), dest)
    tmp.unlink()
    (dest / "nfpm").chmod(0o755)
    print("nfpm", n["version"])


def package(a):
    """deb and rpm by nfpm; SOURCE_DATE_EPOCH (the date of the commit) is the time of every file in them."""
    out = pathlib.Path(need(a.out, "--out"))
    out.mkdir(parents=True, exist_ok=True)
    exe = pathlib.Path(need(a.nfpm, "--nfpm")).resolve() / "nfpm"
    version = need(a.version, "--version")
    build_dir = str(pathlib.Path(need(a.bin, "--bin")).resolve().parent)
    # nfpm expands environment variables only in some fields (not in the paths of the files): the three placeholders are put in here
    text = (ROOT / "packaging/nfpm.yaml").read_text()
    for k, v in (("${BUILD_DIR}", build_dir), ("${VERSION}", version), ("${ARCH}", "amd64")):
        text = text.replace(k, v)
    cfg = ROOT / "build/nfpm.yaml"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(text)
    env = dict(os.environ)
    env["SOURCE_DATE_EPOCH"] = str(int(need(a.date, "--date")))
    for kind in ("deb", "rpm"):
        run([exe, "package", "--config", cfg, "--packager", kind, "--target", out], cwd=ROOT, env=env)


def sums(a):
    d = pathlib.Path(need(a.dir, "DIR"))
    lines = ["%s  %s\n" % (sha256(p), p.name) for p in sorted(d.iterdir()) if p.is_file() and p.name != "SHA256SUMS"]
    (d / "SHA256SUMS").write_text("".join(lines))
    print("".join(lines), end="")


def ldd(path):
    out = subprocess.run(["ldd", str(path)], check=True, capture_output=True, text=True).stdout
    libs = []
    for line in out.splitlines():
        if "=>" in line:
            parts = line.split("=>")[1].split()
            if parts and parts[0].startswith("/"):
                libs.append(parts[0])
    return libs


def rootfs(a):
    """What the OpenSC module needs that the final image does not have. The PC/SC client library is loaded by OpenSC with dlopen, so ldd does not show it."""
    out = pathlib.Path(need(a.out, "--out"))
    core = ("libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1")
    module = pathlib.Path("/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so")
    pcsc = pathlib.Path("/usr/lib/x86_64-linux-gnu/libpcsclite.so.1")
    want = {module, pcsc}
    for p in (module, pcsc):
        for lib in ldd(p):
            if pathlib.Path(lib).name not in core:
                want.add(pathlib.Path(lib))
    for p in sorted(want):
        real = p.resolve()
        dst = out / str(p).lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(real, dst)
        dst.chmod(0o755)
        print(p)
    for need_name in ("opensc-pkcs11.so", "libpcsclite.so.1", "libopensc.so", "libcrypto.so"):
        if not any(need_name in str(p) for p in want):
            sys.exit("release.py: %s is not in the closure" % need_name)


def test(a):
    """The unit tests with the pinned compiler and the pinned sources (what CI runs); the results are JUnit XML in build/results."""
    depsdir = ROOT / "build/deps"
    nimdir = ROOT / "build/nim"
    pins_check(None)
    toolchain(argparse.Namespace(dir=str(nimdir)))
    deps(argparse.Namespace(dir=str(depsdir)))
    env = dict(os.environ)
    env["NIMHSM_DEPS"] = str(depsdir)
    env["PATH"] = str(nimdir / "bin") + os.pathsep + env["PATH"]
    run([sys.executable, ROOT / "tools/run-tests.py"], cwd=ROOT, env=env)


def git_line(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def build_args(version, commit):
    return ["--build-arg", "VERSION=" + version, "--build-arg", "COMMIT=" + commit]


def two_builds(version, commit):
    """The program built twice in the container, each time from nothing; the two must be the same file."""
    bins = []
    for i in (1, 2):
        dest = ROOT / ("build/bin%d" % i)
        if dest.exists():
            shutil.rmtree(dest)
        run(["docker", "build", "--no-cache", "--target", "binary", *build_args(version, commit), "--output", "type=local,dest=%s" % dest, "."], cwd=ROOT)
        bins.append(dest / "nimhsm")
    same(argparse.Namespace(a=str(bins[0]), b=str(bins[1])))
    return bins


def repro(a):
    """The check that runs on every change (not only at a release): two builds from nothing give one SHA-256."""
    two_builds("0.0.0-ci", git_line("rev-parse", "HEAD"))


def release(a):
    """Everything that is attached to a release, from a clean tree: the program built twice in the container from nothing (the two must be the same file),
    the archive, the deb and the rpm, the bill of materials, the checksums."""
    tag = need(a.tag, "--tag")
    if not tag.startswith("v"):
        sys.exit("release.py: the tag %r does not start with v" % tag)
    version = tag[1:]
    check_clean(None)
    commit = git_line("rev-parse", "HEAD")
    date = git_line("log", "-1", "--format=%ct")
    out = ROOT / a.out
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    bins = two_builds(version, commit)
    nfpm(argparse.Namespace(dir=str(ROOT / "build/nfpm")))
    archive(argparse.Namespace(bin=str(bins[0]), version=version, date=date, out=str(out)))
    package(argparse.Namespace(bin=str(bins[0]), version=version, date=date, out=str(out), nfpm=str(ROOT / "build/nfpm")))
    sbom(argparse.Namespace(version=version, commit=commit, date=date, out=str(out / ("nimhsm_%s.cdx.json" % version))))
    sums(argparse.Namespace(dir=str(out)))


def image(a):
    """The image of the release (the same program: it copies the stage `binary`), and with --push the push; prints the digest to sign."""
    version = need(a.version, "--version").lstrip("v")
    ref = "%s:%s" % (need(a.repo, "--repo"), version)
    run(["docker", "build", *build_args(version, git_line("rev-parse", "HEAD")), "-t", ref, "."], cwd=ROOT)
    if a.push:
        run(["docker", "push", ref])
        digest = subprocess.run(["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", ref], check=True, capture_output=True, text=True).stdout.strip()
        print(digest)
        if os.environ.get("GITHUB_OUTPUT"):
            name, _, sha = digest.partition("@")
            with open(os.environ["GITHUB_OUTPUT"], "a") as f:
                f.write("digest=%s\nname=%s\nsha=%s\n" % (digest, name, sha))


def same(a):
    x, y = sha256(a.a), sha256(a.b)
    print(x, a.a)
    print(y, a.b)
    if x != y:
        sys.exit("release.py: the two builds differ")
    print("the same")


def gh_verify(target, repo, bundle=None):
    cmd = ["gh", "attestation", "verify", target, "--repo", repo, "--signer-workflow", "%s/.github/workflows/release.yml" % repo]
    if bundle:
        cmd += ["--bundle", bundle]
    run(cmd)


def verify(a):
    """What a consumer does, run on what the release job made: a failure fails the release."""
    d = pathlib.Path(need(a.dist, "--dist"))
    repo = need(a.repo, "--repo")
    sums_file = d / "SHA256SUMS"
    run(["cosign", "verify-blob", "--bundle", str(d / "SHA256SUMS.sigstore.json"),
         "--certificate-identity-regexp", "^https://github.com/%s/.github/workflows/release.yml@refs/(tags/v|heads/main)" % repo,
         "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", str(sums_file)])
    names = [line.split("  ", 1)[1] for line in sums_file.read_text().splitlines() if line]
    if not names:
        sys.exit("release.py: SHA256SUMS lists no file")
    for n in names:
        gh_verify(str(d / n), repo, a.bundle)
    if a.image:
        gh_verify("oci://" + a.image, repo)
    print("verified: SHA256SUMS and %d files%s" % (len(names), " and the image" if a.image else ""))


def notes(a):
    version = need(a.version, "--version").lstrip("v")
    text = (ROOT / "CHANGELOG.md").read_text()
    start = text.find("## [%s]" % version)
    if start < 0:
        sys.exit("release.py: CHANGELOG.md has no section for %s" % version)
    end = text.find("\n## [", start + 1)
    body = text[start:end if end > 0 else len(text)].strip() + "\n"
    pathlib.Path(need(a.out, "--out")).write_text(body)
    print(body, end="")


def copy(a):
    shutil.copyfile(need(a.src, "SRC"), need(a.dst, "DST"))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-clean").set_defaults(fn=check_clean)
    sub.add_parser("pins").set_defaults(fn=pins_check)
    for name, fn in (("deps", deps), ("toolchain", toolchain), ("nfpm", nfpm), ("sums", sums)):
        p = sub.add_parser(name)
        p.add_argument("dir")
        p.set_defaults(fn=fn)
    p = sub.add_parser("build")
    for o in ("--out", "--deps", "--nim"):
        p.add_argument(o, required=True)
    # VERSION and COMMIT in the environment are what the Dockerfile passes (an exec-form RUN does not expand its build arguments)
    p.add_argument("--version", default=os.environ.get("VERSION", ""))
    p.add_argument("--commit", default=os.environ.get("COMMIT", ""))
    p.add_argument("--cache", default=str(ROOT / "build/nimcache"))
    p.set_defaults(fn=build)
    p = sub.add_parser("archive")
    for o in ("--bin", "--version", "--date", "--out"):
        p.add_argument(o, required=True)
    p.set_defaults(fn=archive)
    p = sub.add_parser("package")
    for o in ("--bin", "--version", "--date", "--out", "--nfpm"):
        p.add_argument(o, required=True)
    p.set_defaults(fn=package)
    p = sub.add_parser("sbom")
    for o in ("--version", "--commit", "--date", "--out"):
        p.add_argument(o, required=True)
    p.set_defaults(fn=sbom)
    p = sub.add_parser("rootfs")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=rootfs)
    sub.add_parser("test").set_defaults(fn=test)
    sub.add_parser("repro").set_defaults(fn=repro)
    p = sub.add_parser("release")
    p.add_argument("--tag", required=True)
    p.add_argument("--out", default="dist")
    p.set_defaults(fn=release)
    p = sub.add_parser("image")
    p.add_argument("--version", required=True)
    p.add_argument("--repo", default="ghcr.io/zystem/nim-hsm")
    p.add_argument("--push", action="store_true")
    p.set_defaults(fn=image)
    p = sub.add_parser("same")
    p.add_argument("a")
    p.add_argument("b")
    p.set_defaults(fn=same)
    p = sub.add_parser("verify")
    p.add_argument("--dist", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--bundle")
    p.add_argument("--image")
    p.set_defaults(fn=verify)
    p = sub.add_parser("notes")
    p.add_argument("--version", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=notes)
    p = sub.add_parser("copy")
    p.add_argument("src")
    p.add_argument("dst")
    p.set_defaults(fn=copy)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
