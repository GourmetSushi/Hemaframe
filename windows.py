"""Build the optional Windows launcher and check its extracted payload."""

import tempfile
import subprocess
import os
from pathlib import Path

with tempfile.TemporaryDirectory(dir=os.getenv("TMPDIR")) as tmp:
    subprocess.run(
        [
            str(
                Path(os.environ["WINDIR"])
                / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
            ),
            "/nologo",
            "/target:winexe",
            "/out:PacketFolio.exe",
            "/resource:PacketFolio.html,viewer",
            "Launcher.cs",
        ],
        check=True,
    )
    subprocess.run(
        [str(Path("PacketFolio.exe").resolve()), "--extract-only"],
        env=dict(os.environ, TMP=tmp, TEMP=tmp),
        check=True,
        timeout=10,
    )
    if (Path(tmp) / "PacketFolio/0.1.0/PacketFolio.html").read_bytes() != Path(
        "PacketFolio.html"
    ).read_bytes():
        raise RuntimeError("Embedded viewer mismatch")
    print("Launcher payload identical")
