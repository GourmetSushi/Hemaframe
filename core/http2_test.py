"""Generated cleartext HTTP/2 connection prefaces, distinct TCP flows."""
import os,struct,subprocess,sys,tempfile
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
cli=Path(sys.argv[1]).resolve();base=(cli.parent/'demo.pcap').read_bytes()
fields='frame.number http2.type http2.length http2.flags http2.streamid'.split()
magic=b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
def settings(payload=b'',flags=0,stream=0,kind=4):
 return magic+len(payload).to_bytes(3,'big')+bytes([kind,flags])+struct.pack('!I',stream)+payload
def entry(k,v):return struct.pack('!HI',k,v)
def packet(i,msg):
 h=bytearray(base[214:268]);assert len(h)==54
 h[34:38]=struct.pack('!HH',49000+i,80);h[47]=24;h[16:18]=struct.pack('!H',40+len(msg));h+=msg
 return struct.pack('<IIII',1,0,len(h),len(h))+h
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'preface.pcap'
 def write(messages):p.write_bytes(base[:24]+b''.join(packet(i,m) for i,m in enumerate(messages)))
 def rows(expr,compare=True):
  args=['-Y',expr,'-T','fields']+[a for f in fields for a in ('-e',f)]
  if compare and len(sys.argv)>2 and not sys.argv[2].startswith('--'):
   expected=subprocess.check_output([sys.argv[2],'-nr',p,*args],timeout=10).splitlines()
   print('TShark',expr,expected,flush=True)
  else:expected=None
  actual=subprocess.check_output([cli,p,*args],timeout=10).splitlines()
  if expected is not None:assert expected==actual,(expected,actual)
  return actual
 full=settings(entry(2,0)+entry(5,16384));write([settings(),full,settings(entry(1,4096),128)])
 expected=[b'1\t4\t0\t0x00\t0',b'2\t4\t12\t0x00\t0',b'3\t4\t6\t0x80\t0']
 assert rows('http2')==expected
 assert rows('http2.length == 12')==expected[1:2]
 assert rows('http2.flags == 128')==expected[2:]
 expr='http2.type == 4 && http2.flags == 0 && http2.streamid == 0 && http2.length > 0'
 assert rows(expr)==expected[1:2]
 if '--cache' in sys.argv:
  subprocess.check_call([cli,'--save-index',p],timeout=10)
  match=subprocess.check_output([cli,'--indexed',p,expr],timeout=8).splitlines()
  assert len(match)==1 and match[0].startswith(b'2\t')
  flags=subprocess.check_output([cli,'--indexed',p,'http2.flags == 128'],timeout=8).splitlines()
  assert len(flags)==1 and flags[0].startswith(b'3\t')
 if '--desktop' in sys.argv:
  sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
  from ui_probe import attach,text,wait,u
  gui=subprocess.Popen([cli.parent/'Hemaframe.exe','--open',p],cwd=d);hwnd=None
  try:
   hwnd=attach(gui);wait(lambda:'3 shown' in text(hwnd))
   for ch in 'http2.length == 12\r':assert u.PostMessageW(hwnd,258,ord(ch),0)
   wait(lambda:'1 shown' in text(hwnd) and 'Filter applied' in text(hwnd))
   assert u.PostMessageW(hwnd,256,112,0);wait(lambda:'1 displayed' in text(hwnd) and 'frame 2' in text(hwnd))
   print('PASS desktop SETTINGS filter and frame attribution')
  finally:
   if hwnd:u.PostMessageW(hwnd,16,0,0)
   try:assert gui.wait(timeout=5)==0
   except subprocess.TimeoutExpired:gui.kill();gui.wait();raise
 write([settings(entry(0xfafa,0)*2730),settings(stream=2**31),full+bytes(9)])
 assert len(rows('http2',False))==3
 bad=[full[:i] for i in range(len(full))]+[settings(flags=1),settings(stream=1),settings(kind=0),settings(b'x'),settings(entry(2,2)),settings(entry(4,2**31)),settings(entry(5,16383)),settings(entry(5,2**24)),settings(entry(1,0)*2731)]
 bad.extend(full[:i]+bytes([full[i]^1])+full[i+1:] for i in range(len(magic)))
 write(bad);assert not rows('http2',False)
 print('PASS initial SETTINGS and',len(bad),'negative cases')