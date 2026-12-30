"""Windows only. Explicit loopback BPF and bound endpoints, never select another adapter."""
import ctypes as c, subprocess, time, sys, socket, tempfile, secrets, os, struct
from pathlib import Path
if not __debug__: raise RuntimeError('Run without -O')
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from ui_probe import windows,setval,attach,wait,text,u
import shutil, statistics
seconds=int(sys.argv[2]); rate=int(sys.argv[3]); count=seconds*rate
ring="--ring" in sys.argv
collision="--collision" in sys.argv
auto='--limit' in sys.argv
assert not auto or (ring and not collision and count==131072)
stride=8192 if auto else 176
per=min(25000,(2**26-24)//stride)
assert not collision or count==30000
assert 1<=seconds<=900 and 100<=rate<=16000 and 25000<count<=5000000

def memory(proc):
 # PROCESS_MEMORY_COUNTERS_EX, Windows x64
 buf=(c.c_size_t*10)()
 assert c.sizeof(buf)==80
 assert c.windll.psapi.GetProcessMemoryInfo(c.c_void_p(int(proc._handle)),buf,80)
 return (buf[2],buf[9])

exe=Path(sys.argv[1]).resolve();main=None
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as tx,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as rx:
 for s in tx,rx:s.bind(('127.0.0.1',0))
 a,b=tx.getsockname()[1],rx.getsockname()[1]
 path=Path(tmp)/'loop.pcap'
 rule=f'udp and src host 127.0.0.1 and dst host 127.0.0.1 and src port {a} and dst port {b}'
 assert shutil.disk_usage(tmp).free>count*stride+512*1024**2
 sentinel=Path(str(path)+".2.pcap")
 if collision:sentinel.write_bytes(b"keep me")
 p=subprocess.Popen([exe],cwd=tmp)
 def choose(path):
  def edit():
   for dlg in windows():
    if dlg==main:continue
    for h in windows(dlg):
     cls=c.create_unicode_buffer(90);u.GetClassNameW(h,cls,90)
     if cls.value=='Edit' and u.GetDlgCtrlID(h) in (1001,1148):return dlg,h
  dlg,h=wait(edit);setval(h,str(path));assert text(h)==str(path);u.PostMessageW(dlg,273,1,0)
 def key(code):assert u.PostMessageW(main,256,code,0)
 def expect(s):
  end=time.monotonic()+4
  while time.monotonic()<end:
   title=text(main)
   if s in title:return title
   time.sleep(.03)
  raise AssertionError((s,title,p.poll()))
 try:
  action='processed' if ring else 'saved'
  main=attach(p);expect('8 shown');key(116)
  assert expect('Capture setup').endswith('Loopback   /   127.0.0.1')
  if '--guards' in sys.argv:
   for ch in 'udp'.ljust(256)+' and port 1':assert u.PostMessageW(main,258,ord(ch),0)
   expect('Invalid capture rule');key(116);expect('Start blocked');assert not path.exists()
   assert u.PostMessageW(main,258,8,0);expect('Capture setup')
  key(122);expect('Segmented')
  mode='Segmented'
  if ring:
   mode='Ring 3';key(120);expect(mode)
  for ch in rule:assert u.PostMessageW(main,258,ord(ch),0)
  assert expect('Save: '+rule)==f'Hemaframe    /    {mode}    /    Loopback   /   127.0.0.1    /    Save: {rule}'
  key(116);choose(path);expect('RECORDING')
  rx.sendto(b'excluded',tx.getsockname());rx.settimeout(2)
  if '--draft' in sys.argv:
   for ch in 'tcp':assert u.PostMessageW(main,258,ord(ch),0)
  token=secrets.token_bytes(8);samples=[];start=time.perf_counter();due=start+1
  for i in range(count):
   payload=token+struct.pack('!I',i)+bytes(stride-60)
   tx.sendto(payload,rx.getsockname());assert rx.recv(stride)==payload
   if i%10==9:time.sleep(max(0,start+(i+1)/rate-time.perf_counter()))
   if collision and i==25000:
    title=expect("Segment 2 stopped")
    assert "RECORDING" not in title and f" 25000 {action} " in title and sentinel.read_bytes()==b"keep me",title
    count=25000;break
   if i%10==9 and time.perf_counter()>=due:
    title=text(main);assert 'RECORDING' in title,title
    now=time.perf_counter();samples.append((now-start,*memory(p)));due=max(due+1,now+0.5)
    if len(samples)%60==0:print(len(samples),samples[-1],title,flush=True)
  elapsed=time.perf_counter()-start
  if auto:
   title=expect('1 GiB session limit');assert 'RECORDING' not in title,title
   count-=1  # the last packet would exceed the cap including PCAP headers
  elif not collision:
   expect(f' {count} {action} ')
   if '--draft' in sys.argv:
    assert u.PostMessageW(main,258,13,0);expect('/    0 shown')
    assert u.PostMessageW(main,258,27,0);expect(f' {(count-1)%per+1} shown')
   key(119);title=expect('Stopped')
  print(title)
  assert f' {count} {action} ' in title and title.endswith('drops 0'),title
  files=[path]+[Path(str(path)+f'.{j}.pcap') for j in range(2,(count+per-1)//per+1)]
  skipped=0
  if ring:
   parts=len(files); skipped=max(0,parts-3)*per
   files=[files[j%3] for j in range(max(0,parts-3),parts)]
   if not collision:assert f'{count-skipped} retained   slot {(parts-1)%3+1} ' in title,title
  assert set(Path(tmp).glob('*.pcap'))==set(files+([sentinel] if collision else []))
  seq=skipped
  for file in files:
   with file.open('rb') as stream:
    header=stream.read(24);assert header[:4]==bytes.fromhex('d4c3b2a1') and header[20:]==bytes(4)
    for _ in range(min(count-seq,per)):
     r=stream.read(stride);assert len(r)==stride and struct.unpack_from('<II',r,8)==(stride-16,)*2
     assert r[16:20]==bytes([2,0,0,0]) and r[20]==0x45 and r[22:24]==struct.pack('!H',stride-20) and r[29]==17 and r[32:40]==socket.inet_aton('127.0.0.1')*2
     assert struct.unpack_from('!HHH',r,40)==(a,b,stride-40)
     assert r[48:]==token+struct.pack('!I',seq)+bytes(stride-60);seq+=1
    assert not stream.read(1)
  assert seq==count
  key(120);expect('Offline');expect(f' {(count-1)%per+1} shown')
  print('verified',seq-skipped,'files',len(files),'seconds',elapsed,'pps',count/elapsed)
  if seconds>=600:assert elapsed>=600 and count/elapsed>=0.95*rate
  for col,name in enumerate(('rss','private'),1):
   early=[r[col] for r in samples if 60<=r[0]<120]
   late=[r[col] for r in samples if elapsed-60<=r[0]<=elapsed]
   print(name,'peak sampled',max(r[col] for r in samples))
   if seconds>=600:
    assert min(len(early),len(late))>=55
    print('minute two / last minute medians',statistics.median(early),statistics.median(late))
    assert statistics.median(late)<=statistics.median(early)+8*1024**2
 finally:
  if main:u.PostMessageW(main,16,0,0)
  try:assert p.wait(timeout=4)==0
  except subprocess.TimeoutExpired:p.kill();p.wait();raise
print("PASS",mode,"loopback")
