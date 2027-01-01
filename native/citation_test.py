"""Windows desktop acceptance; only the bundled synthetic capture."""
import hashlib, subprocess, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from desktop_gate import require_desktop
require_desktop()
from ui_probe import attach, text, wait, u
if not __debug__: raise SystemExit('Assertions required')
exe=Path(sys.argv[1]).resolve()
pcap=exe.parent/'demo.pcap'
hash_id=hashlib.sha256(pcap.read_bytes()).hexdigest()
code=f'HF1:{hash_id}:6:dst:36:80'
dns=f'HF1:{hash_id}:2:src:34:53'
for token,expected in [(dns,'Port matched: frame 2'),(code,'Port matched: frame 6'),(code[:-1]+'1','Citation rejected'),
 (code.replace(':dst:',':src:'),'Citation rejected'),(code.replace(hash_id,'0'*64),'Citation rejected'),
 (code.replace(':6:',':0:'),'Citation rejected')]:
    proc=subprocess.Popen([exe,'--cite',pcap,token]); window=None
    try:
        window=attach(proc);wait(lambda:expected in text(window))
        if token==dns:
            # F2 uses actual selection. Only row 2 is non-TCP immediately before TCP.
            assert u.PostMessageW(window,256,113,0)
            wait(lambda:'Select a TCP packet first' in text(window))
            assert u.PostMessageW(window,256,40,0)
            assert u.PostMessageW(window,256,113,0)
            wait(lambda:'6 shown' in text(window) and 'Stream ' in text(window))
    finally:
        if window:u.PostMessageW(window,16,0,0)
        try:assert proc.wait(timeout=4)==0
        except subprocess.TimeoutExpired:proc.kill();proc.wait();raise
print('PASS offline desktop HF1 acceptance and rejection')
