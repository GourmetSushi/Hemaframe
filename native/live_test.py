"""Windows only. Explicit loopback BPF and bound endpoints, never select another adapter."""
import ctypes as c, subprocess, time, sys, socket, tempfile, secrets, os, struct
from pathlib import Path
if not __debug__: raise RuntimeError('Run without -O')
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from ui_probe import attach,click,wait,status,button,field,text,setval,u
def verify(blob,token,a,b):
 assert blob[:4]==bytes.fromhex('d4c3b2a1') and struct.unpack_from('<I',blob,20)[0]==0
 at=24
 for seq in range(3):
  cap,wire=struct.unpack_from('<II',blob,at+8);at+=16
  packet=blob[at:at+cap];at+=cap
  assert cap==wire==len(packet) and packet[:4]==bytes([2,0,0,0])
  ip=packet[4:];assert ip[0]==69 and ip[9]==17 and ip[12:20]==socket.inet_aton('127.0.0.1')*2
  assert struct.unpack_from('!HHH',ip,20)==(a,b,len(ip)-20)
  assert ip[28:]==token+bytes([seq])
 assert at==len(blob),'Unexpected extra record'

exe=Path(sys.argv[1]).resolve();main=None
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as tx,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as rx:
 for s in tx,rx:s.bind(('127.0.0.1',0))
 a,b=tx.getsockname()[1],rx.getsockname()[1]
 path=Path(tmp)/'loop.pcap'
 rule=f'udp and src host 127.0.0.1 and dst host 127.0.0.1 and src port {a} and dst port {b}'
 p=subprocess.Popen([exe,'--prepare-loopback',path,str(a),str(b)],cwd=tmp)
 def key(code):assert u.PostMessageW(main,256,code,0)
 def expect(s):
  end=time.monotonic()+4
  while time.monotonic()<end:
   title=text(main)
   if s in title:return title
   time.sleep(.03)
  raise AssertionError((s,title,p.poll()))
 def expr(s):
  for ch in s+'\r':assert u.PostMessageW(main,258,ord(ch),0)
 try:
  main=attach(p)
  assert expect('Ready: Loopback').endswith(rule) and not path.exists()
  key(116);expect('RECORDING');rx.sendto(b'excluded',tx.getsockname())
  token=secrets.token_hex(4).encode();start=time.perf_counter()
  tx.sendto(token+b'\x00',rx.getsockname());expect('1 shown');print('First row seconds',time.perf_counter()-start)
  key(118);expect('PAUSED')
  for i in (1,2):tx.sendto(token+bytes([i]),rx.getsockname())
  assert '1 shown' in expect('3 saved');key(118);expect('3 shown')
  expr('tcp');assert 'RECORDING' in expect('0 shown');expr('\x1b');expect('3 shown')
  expr('udp.dstport == '+str(b));assert 'RECORDING' in expect('3 shown')
  key(119);expect('Stopped');verify(path.read_bytes(),token,a,b)
  key(120);expect('3 shown');expect('Offline')
  print('PASS native live, BPF exclusion, pause, filter, stop and reopen')
 finally:
  if main:u.PostMessageW(main,16,0,0)
  try:assert p.wait(timeout=4)==0
  except subprocess.TimeoutExpired:p.kill();p.wait();raise
