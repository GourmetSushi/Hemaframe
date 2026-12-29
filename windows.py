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
    from icon import render
    render(Path(tmp)/"mark.ico")
    exe = out / "Hemaframe.exe"
    subprocess.run(
        [
            str(
                Path(os.environ["WINDIR"])
                / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
            ),
            "/nologo",
            "/platform:x64",
            "/target:winexe",
            "/win32icon:"+str(Path(tmp)/"mark.ico"),
            "/codepage:65001",
            "/out:" + str(exe),
            "/resource:Hemaframe.html,viewer",
            *["/reference:" + str(out / f) for f in libs],
            "Launcher.cs", "Workbench.cs", "Studio.cs", "Capture.cs",
        ],
        check=True,
    )
    subprocess.run([sys.executable, "-B", "build.py", "."],cwd="indexer",check=True)
    shutil.copyfile("indexer/build/app.exe",out/"FrameIndex.exe")
    shutil.copyfile("indexer/build/app.exe",out/"hemaframe-cli.exe")
    shutil.copyfile("WORKBENCH.md",out/"START-HERE.txt")
    subprocess.run(["node", "-e", "const fs=require('fs');"+Path('parser.js').read_text(encoding='utf-8')+"\ninit(fs.readFileSync('core.wasm'));fs.writeFileSync(process.argv[1],demo());",str(out/'demo.pcap')],check=True)
    shutil.copyfile("LICENSE", out / "Hemaframe-LICENSE")
    shutil.copytree("blood-notices", out / "blood-notices")
    if not __debug__: raise RuntimeError("Assertions required")
    for script in ("indexer/native_test.py", "inspect_test.py"):
        subprocess.run([sys.executable,script,out/"hemaframe-cli.exe",out/"demo.pcap"],check=True)
    if os.getenv("GITHUB_ACTIONS") != "true":
        subprocess.run([sys.executable, "desktop_test.py", exe], check=True)
    shutil.make_archive("Hemaframe-windows-x64", "zip", out)
    with zipfile.ZipFile("Hemaframe-cli-windows-x64.zip", "w", zipfile.ZIP_DEFLATED) as cli:
        for f in [out/"hemaframe-cli.exe", out/"FrameIndex.exe", out/"demo.pcap", out/"START-HERE.txt", out/"Hemaframe-LICENSE", *(out/"blood-notices").rglob("*")]:
            if f.is_file(): cli.write(f, f.relative_to(out))