"""Build the deployable Python 3.12 x86_64 archive from this Git checkout."""
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
BASE = "f52afd3930e3b91560a8053ab282762e1f6c0f4c"
ARCHIVE = "release/compass-console-release.zip"


def main():
    npm = "npm.cmd" if os.name == "nt" else "npm"
    for args in (["ci"], ["run", "build"]):
        subprocess.run([npm, *args], cwd=ROOT / "ui", check=True)
    shutil.copyfile(ROOT / "ui/dist/index.html", ROOT / "function/guard/web/index.html")
    # The immutable, tested Linux dependency layer is shared across application releases.
    # Read only python/ from this verified blob. All application and UI files come from HEAD.
    def git_file(path):
        return subprocess.check_output(["git", "show", BASE + ":" + path], cwd=ROOT)
    base = git_file(ARCHIVE)
    assert hashlib.sha256(base).hexdigest() == git_file(ARCHIVE + ".sha256").decode().strip()
    destination = ROOT / ARCHIVE
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp, ZipFile(io.BytesIO(base)) as deps:
        result = Path(tmp) / "bundle.zip"
        def write(out, name, data):
            entry = ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            out.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=7)
        with ZipFile(result, "w") as out:
            for path in sorted((ROOT / "function").rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts and path.suffix in {".py", ".txt", ".json", ".html"}:
                    write(out, path.relative_to(ROOT).as_posix(), path.read_bytes().replace(b"\r\n", b"\n"))
            for name in sorted(deps.namelist()):
                if name.startswith("python/") and not name.endswith("/"):
                    write(out, name, deps.read(name))
        digest = hashlib.sha256(result.read_bytes()).hexdigest()
        os.replace(result, destination)
        Path(str(destination) + ".sha256").write_text(digest + "\n", encoding="ascii", newline="\n")
        print(digest)


if __name__ == "__main__":
    main()
