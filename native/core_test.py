from pathlib import Path
import subprocess,sys,tempfile,os,struct
if not __debug__:raise RuntimeError('Assertions required')
exe=Path(sys.argv[1]).resolve();demo=exe.parent/'demo.pcap'
def call(*args,code=0):
 r=subprocess.run([exe,*args],capture_output=True,timeout=15)
 assert r.returncode==code,(r.returncode,r.stdout[:200],r.stderr[:200]);return r.stdout.decode().strip()
with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as tmp:
 ref=Path(tmp)/'before.pcap';data=demo.read_bytes();ref.write_bytes(data[:198]);
 assert call(demo,'--compare',ref)=='new_flows=1 frames=6 first=3'
 assert call(demo,'--compare',demo)=='new_flows=0 frames=0 first=0'
 ref.write_bytes(data[:120]);call(demo,'--compare',ref,code=2)
 for expr,n in [('!(tcp || udp)',0),('udp.port != 53',0),('tcp && (frame.number >= 7 || http)',3),('ip.dst == 192.0.2.14',4),('http || tcp && frame.number < 5',4)]:
  assert len(call(demo,'--analyze',expr).splitlines())==n,expr
 for expr in ['(','udp.port == 65536','frame.number >= -1','tcp ||','!'*64+'tcp','tcp && (dns']:
  call(demo,'--analyze',expr,code=3)
 print('PASS native comparison, evidence, invalid baselines and bounded typed filters')
