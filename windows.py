"""Build and exercise the Windows x64 desktop distribution."""

import sys
import hashlib
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

version = "1.0.3537.50"
with tempfile.TemporaryDirectory(dir=os.getenv("TMPDIR")) as tmp:
    pkg = Path(tmp) / "sdk.zip"
    subprocess.run(
        [
            "curl",
            "-qfsSL",
            "--max-time",
            "90",
            f"https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/{version}/microsoft.web.webview2.{version}.nupkg",
            "-o",
            pkg,
        ],
        check=True,
    )
    if (
        hashlib.sha256(pkg.read_bytes()).hexdigest()
        != "5ea526bbd728adda0da4d31219267e96460494a427e4894c4e09d9f320f4b9aa"
    ):
        raise RuntimeError("Unexpected SDK archive")
    out = Path(tmp) / "dist"
    out.mkdir()
    libs = ["Microsoft.Web.WebView2.Core.dll", "Microsoft.Web.WebView2.WinForms.dll"]
    with zipfile.ZipFile(pkg) as z:
        for member in ["lib/net462/" + f for f in libs] + [
            "runtimes/win-x64/native/WebView2Loader.dll",
            "LICENSE.txt",
            "NOTICE.txt",
        ]:
            (out / Path(member).name).write_bytes(z.read(member))
    exe = out / "PacketFolio.exe"
    subprocess.run(
        [
            str(
                Path(os.environ["WINDIR"])
                / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
            ),
            "/nologo",
            "/platform:x64",
            "/target:winexe",
            "/out:" + str(exe),
            "/resource:PacketFolio.html,viewer",
            *["/reference:" + str(out / f) for f in libs],
            "Launcher.cs",
        ],
        check=True,
    )
    shutil.copyfile("LICENSE", out / "PacketFolio-LICENSE")
    shutil.copytree("blood-notices", out / "blood-notices")
    subprocess.run([sys.executable, "desktop_test.py", exe], check=True)
    shutil.make_archive("PacketFolio-windows-x64", "zip", out)
