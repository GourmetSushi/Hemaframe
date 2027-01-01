"""Verify a CI-built or anonymously downloaded portable ZIP on a Windows test host."""
import hashlib, os, subprocess, sys, tempfile, zipfile
from pathlib import Path
root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
from desktop_gate import require_desktop
require_desktop()
if not __debug__:
    raise RuntimeError('Assertions required')
archive = Path(sys.argv[1]).resolve()
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
print('ZIP SHA-256:', digest, flush=True)
if len(sys.argv) == 3:
    assert digest == sys.argv[2].lower()
expected = {'Hemaframe.exe', 'hemaframe-cli.exe', 'demo.pcap', 'before.pcap', 'START-HERE.txt', 'LICENSE',
            'blood-notices/LICENSE', 'blood-notices/THIRD-PARTY-NOTICES.md', 'blood-notices/UNICODE-LICENSE.txt'}
with tempfile.TemporaryDirectory(prefix='Hemaframe clean install ') as temp:
    folder = Path(temp).resolve()
    assert root not in folder.parents
    with zipfile.ZipFile(archive) as z:
        assert sorted(z.namelist()) == sorted(expected)
        assert all(0 < item.file_size < 64*1024*1024 for item in z.infolist())
        assert z.read('demo.pcap') == bytes.fromhex((root/'native/demo.hex').read_text())
        # Two complete DNS packets, independently checked against the original fixture.
        assert z.read('before.pcap') == z.read('demo.pcap')[:198]
        for name in expected - {'Hemaframe.exe','hemaframe-cli.exe','demo.pcap','before.pcap'}:
            src = root / ('native/README.md' if name == 'START-HERE.txt' else name)
            assert z.read(name).replace(b'\r\n', b'\n') == src.read_bytes().replace(b'\r\n', b'\n')
        z.extractall(folder)
    # Do not let a runner's toolchains supply missing DLLs or executables.
    windows = Path(os.environ['SystemRoot'])
    env = os.environ.copy()
    env['PATH'] = os.pathsep.join(map(str, (windows / 'System32', windows)))
    env.pop('HF_TSHARK', None)
    for current, baseline, output in [('demo.pcap','before.pcap','new_flows=1 frames=6 first=3'),
                                      ('before.pcap','demo.pcap','new_flows=0 frames=0 first=0')]:
        result = subprocess.run([folder/'hemaframe-cli.exe',current,'--compare',baseline],
                                cwd=folder,env=env,check=True,capture_output=True,text=True,timeout=15)
        assert result.stdout.strip() == output, result.stdout
    delta = subprocess.run([folder/'hemaframe-cli.exe','before.pcap','--diff','demo.pcap'],
                           cwd=folder,env=env,check=True,capture_output=True,text=True,timeout=15)
    assert delta.stdout.strip() == 'new_flows=0 frames=0 first=0 shared_flows=1 baseline_only=1 first_baseline=3'
    print('PASS bundled comparison in both directions and baseline evidence', flush=True)
    for script, exe, *args in [('core_test.py','hemaframe-cli.exe'), ('input_test.py','Hemaframe.exe','--sync'),
                               ('citation_test.py','Hemaframe.exe'),
                               ('focus_test.py','Hemaframe.exe'), ('focus_test.py','Hemaframe.exe','--interleaved'),
                               ('focus_test.py','Hemaframe.exe','--bench')]:
        subprocess.run([sys.executable,root/'native'/script,folder/exe,*args],cwd=folder,env=env,check=True,timeout=90)
print('PASS Windows-only PATH, clean portable ZIP, CLI, shutdown, demo, TCP pin and sparse navigation')