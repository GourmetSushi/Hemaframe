"""Windows only. Explicit loopback BPF and bound endpoints, never select another adapter."""
import ctypes as c, subprocess, time, sys, socket, tempfile, secrets, os, struct
from pathlib import Path
if not __debug__: raise RuntimeError('Run without -O')
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from ui_probe import attach,text,u
exe=Path(sys.argv[1]).resolve();main=None
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as tx,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as rx:
 for s in tx,rx:s.bind(('127.0.0.1',0))
 a,b=tx.getsockname()[1],rx.getsockname()[1]
 path=Path(tmp)/'loop.pcap'
 rule=f'udp and src host 127.0.0.1 and dst host 127.0.0.1 and src port {a} and dst port {b}'
 count=int(sys.argv[2]);rate=int(sys.argv[3]);assert 1000<=count<=90000 and 100<=rate<=20000
 p=subprocess.Popen([exe,'--prepare-loopback',path,str(a),str(b)],cwd=tmp)
 def key(code):assert u.PostMessageW(main,256,code,0)
 def expect(s):
  end=time.monotonic()+4
  while time.monotonic()<end:
   title=text(main)
   if s in title:return title
   time.sleep(.03)
  raise AssertionError((s,title,p.poll()))
 try:
  main=attach(p)
  assert expect('Ready: Loopback').endswith(rule) and not path.exists()
  key(116)
  expect('RECORDING');rx.sendto(b'excluded',tx.getsockname())
  token=secrets.token_bytes(8);samples=[];start=time.perf_counter()
  for i in range(count):
   payload=token+struct.pack('!I',i)+bytes(116)
   tx.sendto(payload,rx.getsockname());rx.settimeout(2);assert rx.recv(512)==payload
   if i%1000==999:samples.append((round(time.perf_counter()-start,3),i+1,text(main).split('/')[1].strip()))
   if i%10==9:
    target=start+(i+1)/rate;time.sleep(max(0,target-time.perf_counter()))
  elapsed=time.perf_counter()-start;deadline=time.perf_counter()+4
  while time.perf_counter()<deadline:
   if f'{count} shown' in text(main):break
   time.sleep(.05)
  title=text(main);print('sent',count,'rate',round(count/elapsed,1),'end lag ms',round(1000*(time.perf_counter()-start-elapsed),2),title)
  key(119);stopped=expect('Stopped');print(stopped);assert 'batches' in stopped;data=path.read_bytes();at=24;ids=[]
  while at<len(data):
   n,wire=struct.unpack_from('<II',data,at+8);assert n==wire==160
   frame=data[at+16:at+16+n];assert frame[32:40]==token and frame[16:24]==socket.inet_aton('127.0.0.1')*2
   ids.append(struct.unpack_from('!I',frame,40)[0]);at+=16+n
  assert ids==list(range(count)) and at==len(data) and f'{count} shown' in title,(len(ids),count)
  print(samples[::5],samples[-1]);print('PASS all ordered payload ids and on-disk frame lengths')
 finally:
  if main:u.PostMessageW(main,16,0,0)
  try:assert p.wait(timeout=4)==0
  except subprocess.TimeoutExpired:p.kill();p.wait();raise
