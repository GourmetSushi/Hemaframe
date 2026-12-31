"""Keep desktop tests opt-in, including those using a non-input desktop."""
from pathlib import Path
import os


def require_desktop():
    if (Path(__file__).resolve().parent / 'build' / 'PAUSE_LOCAL_TESTS').exists():
        raise SystemExit('Local desktop tests paused. Use hosted CI.')
    if os.environ.get('HEMAFRAME_DESKTOP_TESTS') != '1':
        raise SystemExit('Desktop tests require explicit HEMAFRAME_DESKTOP_TESTS=1 on a dedicated test machine.')
