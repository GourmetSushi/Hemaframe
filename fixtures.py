"""Fetch only public test fixtures at one pinned upstream revision into scratch."""

import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

with TemporaryDirectory(dir=os.getenv("TMPDIR")) as t:
    for name, n in [
        ("dhcp", 4),
        ("dhcp_big_endian", 4),
        ("comments", 5),
        ("dtls12-aes128ccm8-dsb", 13),
    ]:
        f = Path(t) / (name + ".pcapng")
        subprocess.run(
            [
                "curl",
                "-qfsSL",
                "https://raw.githubusercontent.com/wireshark/wireshark/c51e89ced7496c8ae21890c389a518ae68823887/test/captures/"
                + f.name,
                "-o",
                str(f),
            ],
            check=True,
        )
        subprocess.run(["node", "spec.mjs", str(f), str(n)], check=True)
