"""Windows only. Explicit loopback BPF and bound endpoints, never select another adapter."""
import ctypes as c, subprocess, time, sys, socket, tempfile, secrets, os, struct
from pathlib import Path
if not __debug__: raise RuntimeError('Run without -O')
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
 p=subprocess.Popen([exe],cwd=tmp)
 try:
  main=attach(p)
  button('Start capture');wait(lambda:status('Loopback'))
  bpf=field('Capture BPF');dest=field('Save PCAP');display=field('Display')
  for cycle in range(2):
   path=Path(tmp)/('controlled %d.pcap'%cycle);setval(dest,str(path))
   rule=f'udp and src host 127.0.0.1 and dst host 127.0.0.1 and src port {a} and dst port {b}'
   setval(bpf,rule)
   def begin():
    assert text(field('Interface'))=='Loopback   /   127.0.0.1'
    assert text(bpf)==rule and text(dest)==str(path)
    click('Start capture')
   if cycle==0:
    setval(dest,str(path)+'|bad.pcap');click('Start capture');wait(lambda:status('new file'))
    setval(dest,str(path))
   begin();wait(lambda:status('RECORDING'))
   rx.sendto(b'excluded',tx.getsockname())
   token=('HF'+secrets.token_hex(3)).encode();start=time.perf_counter()
   if cycle:click('Pause display')
   for i in range(3):tx.sendto(token+bytes([i]),rx.getsockname())
   if cycle:
    wait(lambda:status('3 captured'));assert status('0 shown') and status('DISPLAY PAUSED');click('Pause display')
   wait(lambda:status('3 shown'));print('Three rows, seconds',time.perf_counter()-start)
   assert status('RECORDING') and status('Destination port: '+str(b))
   setval(display,'tcp');click('Apply');wait(lambda:status('0 shown'))
   setval(display,'udp.port == '+str(b));click('Apply');wait(lambda:status('3 shown'))
   assert status('RECORDING') and status('7f 00 00 01') and status(' '.join('%02x'%n for n in token))
   click('Stop');wait(lambda:status('Stopped'))
   blob=path.read_bytes();verify(blob,token,a,b)
   assert len(subprocess.check_output([exe.parent/'FrameIndex.exe',path,'--analyze','udp'],timeout=6).splitlines())==3
   click('Reopen');wait(lambda:status('File  |  3 shown'));assert status('7f 00 00 01')
   begin();wait(lambda:status('new file'));assert path.read_bytes()==blob
  path=Path(tmp)/'cancel.pcap';setval(dest,str(path));begin();wait(lambda:status('RECORDING'))
  u.PostMessageW(main,16,0,0);assert p.wait(timeout=4)==0 and path.stat().st_size==24
  main=None
  print('PASS live loopback, fields, hex, filter, stop, reopen, overwrite guard, restart')
 finally:
  if main:u.PostMessageW(main,16,0,0)
  try:p.wait(timeout=4)
  except subprocess.TimeoutExpired:p.kill();p.wait()