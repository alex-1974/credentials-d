#!/usr/bin/env python3
"""Install native DMD from the exact archives authenticated in PR #106.

The frozen digest binds the bytes to the earlier GPG qualification.
Fresh signatures and revocation are checked by the separate qualification gate.
"""
import hashlib
import hmac
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

def main():
    system, machine = platform.system(), platform.machine().lower()
    compiler = sys.argv[1] if len(sys.argv) == 2 else ""
    if system == "Windows" and machine in ("amd64", "x86_64") and compiler == "dmd-2.111.0":
        version, filename = "2.111.0", "dmd.2.111.0.windows.7z"
        expected = "c26f7146718331e728716bda361ef7b65083ae853e36766294cc41661ab94010"
        relative = "dmd2/windows/bin64"
        exe = ".exe"
    elif system == "Darwin" and machine == "x86_64" and compiler == "dmd-2.113.0":
        version, filename = "2.113.0", "dmd.2.113.0.osx.tar.xz"
        expected = "0e8aa53b9a725fc9fd467ca5aed2bb383c41e596340fa94930a0b12ef13e6425"
        relative = "dmd2/osx/bin"
        exe = ""
    else:
        raise SystemExit("Unsupported native DMD platform/version")
    env_file, path_file = Path(os.environ["GITHUB_ENV"]), Path(os.environ["GITHUB_PATH"])
    work = Path(tempfile.mkdtemp(prefix="verified-native-dmd-", dir=os.environ["RUNNER_TEMP"]))
    archive, extracted = work / filename, work / "extracted"
    url = f"https://downloads.dlang.org/releases/2.x/{version}/{filename}"
    try:
        subprocess.run(["curl", "--fail", "--location", "--silent", "--show-error",
                        "--proto", "=https", "--proto-redir", "=https", "--retry", "3",
                        "--connect-timeout", "20", "--max-time", "300", "--max-filesize",
                        "200000000", "--output", str(archive), url], check=True)
        with archive.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise SystemExit("Archive digest mismatch")
        print(f"Verified {compiler} {system} SHA-256 {actual}", flush=True)
        extracted.mkdir()
        if system == "Windows":
            sevenzip = Path(os.environ["ProgramFiles"]) / "7-Zip" / "7z.exe"
            subprocess.run([str(sevenzip), "x", "-y", "-o" + str(extracted), str(archive)], check=True)
        else:
            subprocess.run(["tar", "-xJf", str(archive), "-C", str(extracted),
                            "--no-same-owner", "--no-same-permissions"], check=True)
        root = extracted / relative
        dmd, dub = root / ("dmd" + exe), root / ("dub" + exe)
        for binary in (dmd, dub):
            if not binary.is_file() or not binary.resolve().is_relative_to(extracted.resolve()):
                raise SystemExit("Missing or invalid bundled executable")
            subprocess.run([str(binary), "--version"], check=True)
        archive.unlink()
        with path_file.open("a", encoding="utf-8") as stream:
            stream.write(str(root) + "\n")
        with env_file.open("a", encoding="utf-8") as stream:
            stream.write("DC=" + dmd.as_posix() + "\n")
            stream.write("DMD=" + dmd.as_posix() + "\n")
    except BaseException:
        shutil.rmtree(work)
        raise

if __name__ == "__main__":
    main()
