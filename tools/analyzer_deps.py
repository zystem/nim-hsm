"""The nimble packages of nim-hsm for nim-analyzer (the `deps-script` of zystem/ci's nim-analyzer.yml).

The analyzer runs in a container and is given `--path:/deps/<name>` for each folder of $NIM_ANALYZER_DEPS, so each
folder must be the one that holds the modules. The sources are the pinned ones of tools/release/pins.json, fetched by
`tools/release/release.py deps` (by commit, as for a release); bearssl_tls keeps its modules in `src/`, so the contents
of `src/` become the folder `bearssl_tls`.

Run by `python3 -I tools/analyzer_deps.py` with NIM_ANALYZER_DEPS set to an existing folder.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
# the folder of each package that holds its modules, inside the folder `release.py deps` makes
MODULES = {"bearssl_tls": "src", "bearssl": ".", "yaml": "."}


def main():
    out = os.environ.get("NIM_ANALYZER_DEPS", "")
    if not out:
        sys.exit("analyzer_deps.py: NIM_ANALYZER_DEPS is not set")
    dest = pathlib.Path(out)
    if not dest.is_dir():
        sys.exit("analyzer_deps.py: NIM_ANALYZER_DEPS is not a folder: %s" % out)
    work = pathlib.Path(tempfile.mkdtemp(prefix="nimhsm-deps-"))
    try:
        subprocess.run([sys.executable, "-I", str(ROOT / "tools/release/release.py"), "deps", str(work)], check=True)
        for name, sub in MODULES.items():
            src = work / name / sub
            if not src.is_dir():
                sys.exit("analyzer_deps.py: %s has no folder %s" % (name, sub))
            shutil.copytree(src, dest / name)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
