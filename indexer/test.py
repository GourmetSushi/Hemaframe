from pathlib import Path
import sys,subprocess,struct,tempfile,os
if not __debug__:raise RuntimeError('Require assertions')
exe=Path(sys.argv[1] if len(sys.argv)>1 else 'build/app.exe').resolve()
assert exe.exists(),'Missing indexer'
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'test trace.pcap'
 def verify(data,n):
  p.write_bytes(data); r=subprocess.run([exe,p],capture_output=True,timeout=30)
  if n<0:assert r.returncode==2,(r.returncode,r.stderr);return
  assert r.returncode==0,(r.returncode,r.stderr)
  rows=r.stdout.splitlines();assert len(rows)==n
  for i,row in enumerate(rows):
   num,off,size=map(int,row.split());assert num==i+1 and data[off:off+size]==b'hello'
 for e in ['<','>']:
  def u(*v):return struct.pack(e+'I'*len(v),*v)
  pc=struct.pack(e+'IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1);frame=u(0,0,5,5)+b'hello';verify(pc+frame,1);verify(pc+frame*51000,51000);verify(pc+frame[:-1],-1);verify(pc+u(0,0,0xffffffff,1),-1)
  sh=u(0x0a0d0d0a,28,0x1a2b3c4d)+struct.pack(e+'HH',1,0)+b'\xff'*8+u(28);it=u(1,20)+struct.pack(e+'HH',1,0)+u(65535,20);ep=u(6,40,0,0,0,5,5)+b'hello'+bytes(3)+u(40)
  def interface(snap):return it[:12]+u(snap,20)
  verify(pc[:16]+u(4,1)+frame,-1);verify(pc[:16]+u(0,1)+frame,-1)
  verify(pc[:16]+u(5,1)+u(0,0,5,50)+b'hello',1)
  second=ep[:8]+u(1)+ep[12:]
  verify(sh+interface(4)+interface(5)+ep,-1)
  verify(sh+interface(4)+interface(5)+second,1)
  verify(sh+interface(0)+ep,1);verify(sh+it+ep+sh+interface(4)+ep,-1)
  verify(sh+interface(4)+u(2)+ep[4:],-1)
  for j in range(1,32):verify(sh+it+ep[:j],-1)
  verify(sh+it+ep,1);verify(sh+it+ep+sh+ep,-1);verify(sh+it+ep[:-4]+u(32),-1);verify(sh+it+ep*27000,27000)
 verify(b'',-1);verify(b'junk',-1)
 print('both endians, cross-window PCAP/PCAPNG, corrupt lengths, interface reset passed')