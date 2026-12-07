#!/usr/bin/env python3
"""Install the qualified native LDC archive on a fresh hosted CI runner."""
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

def main():
    if len(sys.argv) != 2 or sys.argv[1] != "ldc-1.41.0":
        raise SystemExit("Unsupported native compiler")
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Windows" and machine in ("amd64", "x86_64"):
        target, suffix = "windows-x64", ".7z"
    elif system == "Darwin" and machine == "x86_64":
        target, suffix = "osx-x86_64", ".tar.xz"
    else:
        raise SystemExit("Unsupported native platform")
    env_file = Path(os.environ["GITHUB_ENV"])
    path_file = Path(os.environ["GITHUB_PATH"])
    work = Path(tempfile.mkdtemp(prefix="verified-native-ldc-", dir=os.environ["RUNNER_TEMP"]))
    filename = "ldc2-1.41.0-" + target + suffix
    archive = work / filename
    url = "https://github.com/ldc-developers/ldc/releases/download/v1.41.0/" + filename
    extracted = work / "extracted"
    try:
        subprocess.run(["curl", "--fail", "--location", "--silent", "--show-error",
                        "--proto", "=https", "--proto-redir", "=https", "--retry", "3",
                        "--connect-timeout", "20", "--max-time", "300", "--max-filesize",
                        "150000000", "--output", str(archive), url], check=True)
        subprocess.run([sys.executable, str(Path(__file__).with_name(
            "verify-native-ldc-archive.py")), target, str(archive)], check=True)
        extracted.mkdir()
        if system == "Windows":
            sevenzip = Path(os.environ["ProgramFiles"]) / "7-Zip" / "7z.exe"
            subprocess.run([str(sevenzip), "x", "-y", "-o" + str(extracted),
                            str(archive)], check=True)
        else:
            subprocess.run(["tar", "-xJf", str(archive), "-C", str(extracted),
                            "--no-same-owner", "--no-same-permissions"], check=True)
        exe = ".exe" if system == "Windows" else ""
        candidates = [p for p in extracted.rglob("ldc2" + exe)
                      if p.is_file() and p.parent.name == "bin"]
        if len(candidates) != 1:
            raise SystemExit("Missing or ambiguous native compiler")
        compiler = candidates[0]
        dub = compiler.with_name("dub" + exe)
        if not dub.is_file():
            raise SystemExit("Bundled DUB missing")
        for binary in (compiler, dub):
            if not binary.resolve().is_relative_to(extracted.resolve()):
                raise SystemExit("Executable outside verified extraction")
            subprocess.run([str(binary), "--version"], check=True)
        archive.unlink()
        with path_file.open("a", encoding="utf-8") as stream:
            stream.write(str(compiler.parent) + "\n")
        with env_file.open("a", encoding="utf-8") as stream:
            # Forward slashes also work with Git Bash and Windows DUB.
            stream.write("DC=" + compiler.as_posix() + "\n")
            stream.write("DMD=" + compiler.as_posix() + "\n")
    except BaseException:
        shutil.rmtree(work)
        raise

if __name__ == "__main__":
    main()
