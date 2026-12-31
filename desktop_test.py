from pathlib import Path
from desktop_gate import require_desktop
require_desktop()
import subprocess
import sys

exe = Path(sys.argv[1]).resolve()
if b"WebView2" not in exe.read_bytes():
    raise SystemExit("Not an embedded WebView2 desktop app")
subprocess.run([exe, "--self-test"], check=True, timeout=40)
print("Desktop window loaded, comparison and field selection passed")
