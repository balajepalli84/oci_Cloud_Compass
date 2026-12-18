"""Build the deployable Python 3.12 x86_64 archive from this Git checkout."""
import hashlib
import sys
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = "release/compass-console-release.zip"


def main():
    npm = "npm.cmd" if os.name == "nt" else "npm"
    for args in (["ci", "--ignore-scripts"], ["run", "build"]):
        subprocess.run([npm, *args], cwd=ROOT / "ui", check=True)
    shutil.copyfile(ROOT / "ui/dist/index.html", ROOT / "function/guard/web/index.html")
    destination = ROOT / ARCHIVE
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        wheels = Path(tmp) / "wheels"
        subprocess.run([sys.executable, "-m", "pip", "download", "--disable-pip-version-check",
                        "--only-binary=:all:", "--no-deps", "--require-hashes", "--dest", str(wheels),
                        "--platform", "manylinux_2_28_x86_64", "--platform", "manylinux2014_x86_64",
                        "--implementation", "cp", "--python-version", "3.12", "--abi", "cp312",
                        "-r", str(ROOT / "release/linux-python312.lock")], check=True)
        result = Path(tmp) / "bundle.zip"
        def write(out, name, data):
            entry = ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            out.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=7)
        with ZipFile(result, "w") as out:
            for path in sorted((ROOT / "function").rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts and (
                        path.suffix in {".py", ".txt", ".json", ".html"} or
                        path == ROOT / "function/guard/db/mysql_endpoint.pem"):
                    write(out, path.relative_to(ROOT).as_posix(), path.read_bytes().replace(b"\r\n", b"\n"))
            installed = set()
            for wheel in sorted(wheels.glob("*.whl")):
                with ZipFile(wheel) as deps:
                    for name in sorted(deps.namelist()):
                        if name.endswith("/") or "__pycache__/" in name:
                            continue
                        parts = name.split("/")
                        if ".." in parts or name.startswith("/") or "\\" in name or ":" in name:
                            raise ValueError(f"Invalid wheel entry {name}")
                        if parts[0].endswith(".data"):
                            if parts[1] in ("purelib", "platlib"):
                                name = "/".join(parts[2:])
                            elif parts[1] in ("scripts", "headers", "data"):
                                continue
                            else:
                                raise ValueError(f"Unsupported wheel layout {name}")
                        if name in installed:
                            raise ValueError(f"Duplicate wheel file {name}")
                        installed.add(name)
                        write(out, "python/" + name, deps.read("/".join(parts)))
        digest = hashlib.sha256(result.read_bytes()).hexdigest()
        os.replace(result, destination)
        Path(str(destination) + ".sha256").write_text(digest + "\n", encoding="ascii", newline="\n")
        print(digest)


if __name__ == "__main__":
    main()
