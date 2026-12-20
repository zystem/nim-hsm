#!/usr/bin/env python3
"""Installs the deb and the rpm of dist/ in clean containers and checks what the package promises.
For each image: the package installs; /usr/bin/nimhsm runs and says its version; the unit, the sysusers file and the example are where they are;
systemd-sysusers makes the user and the group `nimhsm` from the file of the package (what the unit does before the start); `nimhsm check`
accepts the example configuration with the files it names made by hand; the package removes cleanly and takes its files with it.
The result is JUnit XML (build/pkgtest.xml); the exit status is the verdict and the XML is checked as well.
usage: pkgtest.py DIST_DIR VERSION [IMAGE ...]     (default images: the ones in IMAGES)
"""
import pathlib
import secrets
import subprocess
import tempfile
import sys
import time
import xml.etree.ElementTree as ET

IMAGES = [("debian:12", "deb"), ("debian:13", "deb"), ("ubuntu:24.04", "deb"), ("fedora:latest", "rpm")]


def docker(*args, check=True):
    r = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError("docker %s: %s%s" % (" ".join(args[:3]), r.stdout[-400:], r.stderr[-400:]))
    return r


def main():
    dist = pathlib.Path(sys.argv[1]).resolve()
    version = sys.argv[2]
    chosen = sys.argv[3:]
    images = [(i, k) for i, k in IMAGES if not chosen or i in chosen]
    suite = ET.Element("testsuite", name="pkgtest")
    failed = 0
    for image, kind in images:
        name = "%s-%s" % (kind, image.replace(":", "-"))
        cname = "nimhsm-pkgtest-" + name
        docker("rm", "-f", cname, check=False)
        docker("run", "-d", "--name", cname, "-v", "%s:/dist:ro" % dist, image, "sleep", "600")
        pkg = "/dist/nimhsm_%s_amd64.deb" % version if kind == "deb" else "/dist/nimhsm-%s-1.x86_64.rpm" % version
        install = (["apt-get", "update", "-qq"], ["apt-get", "install", "-y", "-qq", pkg]) if kind == "deb" else (["dnf", "install", "-y", "-q", pkg],)
        remove = ["apt-get", "remove", "-y", "-qq", "nimhsm"] if kind == "deb" else ["dnf", "remove", "-y", "-q", "nimhsm"]
        ex = lambda *a: docker("exec", cname, *a, check=False)

        def case(title, fn):
            nonlocal failed
            t0 = time.time()
            tc = ET.SubElement(suite, "testcase", classname=name, name=title)
            try:
                msg = fn()
                if msg:
                    raise AssertionError(msg)
            except Exception as e:  # a failed check and a broken container are both a failure of this case
                failed += 1
                ET.SubElement(tc, "failure", message=str(e)[:500])
            tc.set("time", "%.2f" % (time.time() - t0))
            print(("ok   " if len(tc) == 0 else "FAIL ") + name + ": " + title + ("" if len(tc) == 0 else "  " + tc[0].get("message")), flush=True)

        def do_install():
            for c in install:
                r = ex(*c)
                if r.returncode != 0:
                    return "%s: %s" % (" ".join(c[:2]), (r.stdout + r.stderr)[-300:])

        def version_runs():
            r = ex("/usr/bin/nimhsm", "version")
            return None if r.stdout.startswith("nimhsm " + version) else "version said %r (%r)" % (r.stdout, r.stderr[-200:])

        def files():
            missing = []
            licence = "/usr/share/doc/nimhsm/copyright" if kind == "deb" else "/usr/share/licenses/nimhsm/LICENSE"
            for f in ("/usr/bin/nimhsm", "/usr/lib/sysusers.d/nimhsm.conf", "/usr/share/nimhsm/nimhsm.minimal.yaml", "/etc/nimhsm", licence):
                if ex("test", "-e", f).returncode != 0:
                    missing.append(f)
            unit = "/usr/lib/systemd/system/nimhsm.service"
            if ex("test", "-e", unit).returncode != 0:
                missing.append(unit)
            return "missing: " + ", ".join(missing) if missing else None

        def sysusers():
            r = ex("systemd-sysusers", "/usr/lib/sysusers.d/nimhsm.conf")
            if r.returncode != 0:
                return "systemd-sysusers: " + (r.stdout + r.stderr)[-300:]
            r = ex("id", "nimhsm")
            return None if r.returncode == 0 and "nimhsm" in r.stdout else "no user nimhsm: " + r.stdout + r.stderr

        def check_example():
            # the example names files by path; the key is a file, the CA files are only read by `serve`
            for cmd in (["mkdir", "-p", "/etc/nimhsm"],):
                ex(*cmd)
            # the key is made here and copied in (no shell inside the container)
            with tempfile.TemporaryDirectory() as td:
                key = pathlib.Path(td) / "soft-key.hex"
                key.write_text(secrets.token_hex(32) + "\n")
                docker("cp", str(key), cname + ":/etc/nimhsm/soft-key.hex")
            ex("chown", "root:root", "/etc/nimhsm/soft-key.hex")     # docker cp keeps the owner of the host
            ex("chmod", "400", "/etc/nimhsm/soft-key.hex")
            ex("cp", "/usr/share/nimhsm/nimhsm.minimal.yaml", "/etc/nimhsm/nimhsm.yaml")
            r = ex("/usr/bin/nimhsm", "check", "-config", "/etc/nimhsm/nimhsm.yaml")
            return None if r.returncode == 0 and "configuration ok" in r.stdout else "check: " + (r.stdout + r.stderr)[-300:]

        def removes():
            r = ex(*remove)
            if r.returncode != 0:
                return "remove: " + (r.stdout + r.stderr)[-300:]
            left = [f for f in ("/usr/bin/nimhsm", "/usr/lib/systemd/system/nimhsm.service", "/usr/lib/sysusers.d/nimhsm.conf") if ex("test", "-e", f).returncode == 0]
            return "left behind: " + ", ".join(left) if left else None

        try:
            case("the package installs", do_install)
            case("nimhsm version runs and prints the version", version_runs)
            case("the files are where they should be", files)
            case("systemd-sysusers makes the user nimhsm from the file of the package", sysusers)
            case("nimhsm check accepts the example configuration", check_example)
            case("the package removes cleanly", removes)
        finally:
            docker("rm", "-f", cname, check=False)
    suite.set("tests", str(len(suite)))
    suite.set("failures", str(failed))
    out = pathlib.Path("build/pkgtest.xml")
    out.parent.mkdir(exist_ok=True)
    ET.ElementTree(suite).write(out, encoding="utf-8", xml_declaration=True)
    # the XML is checked too: a file that is missing or not closed is a failure whatever the exit status
    root = ET.parse(out).getroot()
    if int(root.get("tests")) != 6 * len(images):
        sys.exit("pkgtest: %s has %s cases, expected %d" % (out, root.get("tests"), 6 * len(images)))
    print("%d cases, %d failed; result in %s" % (len(suite), failed, out))
    sys.exit(1 if failed else 0)


main()
