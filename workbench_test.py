"""Exercise the packaged Windows application, without requesting a network adapter."""
import subprocess, sys, os, tempfile, struct
from pathlib import Path
exe, engine, demo = map(lambda s:Path(s).resolve(),sys.argv[1:4])
if not __debug__:raise SystemExit('Do not use -O')
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
 d=Path(tmp);large=d/'large sample.pcap';result=d/'report.txt'
 frame=bytes.fromhex('02000000000102000000000288b5')+bytes(1010)
 with large.open('wb') as f:
  f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for i in range(131072):f.write(struct.pack('<IIII',1700000000,i,1024,1024)+frame)
 assert (exe.parent/'FrameIndex.exe').exists(),'native index not packaged'
 p=subprocess.run([exe,'--workbench-test',demo,large,result],env=(dict(os.environ,HEMAFRAME_WIRESHARK=str(engine)) if sys.argv[2]!="auto" else os.environ.copy()),timeout=120)
 print(result.read_text() if result.exists() else 'No acceptance report')
 assert p.returncode==0 and result.exists() and 'PASS' in result.read_text() and 'GUARDS OK' in result.read_text() and 'NATIVE OK' in result.read_text() and 'WORKFLOW OK' in result.read_text()