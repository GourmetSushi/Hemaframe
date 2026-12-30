"""Generated QUIC v1 headers, opaque dummy bodies."""
import os,struct,subprocess,sys,tempfile
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
cli=Path(sys.argv[1]).resolve();base=(cli.parent/'demo.pcap').read_bytes()
fields='frame.number quic.header_form quic.version quic.long.packet_type quic.dcil quic.scil quic.length'.split()
def packet(i,msg):
 h=bytearray(base[40:82]);struct.pack_into('!H',h,16,len(msg)+28);struct.pack_into('!HHH',h,34,49000+i,443,len(msg)+8)
 return struct.pack('<IIII',1,0,len(h)+len(msg),len(h)+len(msg))+h+msg
def long(kind,dc,sc):return bytes([192+16*kind])+struct.pack('!I',1)+bytes([dc])+bytes(range(dc))+bytes([sc])+bytes(range(sc))
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'quic.pcap'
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
 initial=long(0,8,4)+b'\0'+struct.pack('!H',0x4000+1178)+bytes(1178)
 handshake=long(2,12,8)+b'\x20'+bytes(32)
 early=long(1,8,8)+b'\x40\x30'+bytes(48)
 write([initial,handshake,early])
 expected=[b'1\t1\t0x00000001\t0\t8\t4\t1178',b'2\t1\t0x00000001\t2\t12\t8\t32',b'3\t1\t0x00000001\t1\t8\t8\t48']
 assert rows('quic')==expected
 expr='quic.long.packet_type == 2 && quic.dcil == 12 && quic.scil == 8 && quic.length == 32'
 assert rows(expr)==expected[1:2]
 assert rows('quic.version == 1 && quic.header_form == 1')==expected
 if '--cache' in sys.argv:
  subprocess.check_call([cli,'--save-index',p],timeout=10)
  match=subprocess.check_output([cli,'--indexed',p,expr],timeout=8).splitlines()
  assert len(match)==1 and match[0].startswith(b'2\t')
  flags=subprocess.check_output([cli,'--indexed',p,'quic.long.packet_type == 1'],timeout=8).splitlines()
  assert len(flags)==1 and flags[0].startswith(b'3\t')
 if '--desktop' in sys.argv:
  sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
  from ui_probe import attach,text,wait,u
  gui=subprocess.Popen([cli.parent/'Hemaframe.exe','--open',p],cwd=d);hwnd=None
  try:
   hwnd=attach(gui);wait(lambda:'3 shown' in text(hwnd))
   for ch in 'quic.long.packet_type == 2\r':assert u.PostMessageW(hwnd,258,ord(ch),0)
   wait(lambda:'1 shown' in text(hwnd) and 'Filter applied' in text(hwnd))
   assert u.PostMessageW(hwnd,256,112,0);wait(lambda:'1 displayed' in text(hwnd) and 'frame 2' in text(hwnd))
   print('PASS desktop QUIC Handshake filter and frame attribution')
  finally:
   if hwnd:u.PostMessageW(hwnd,16,0,0)
   try:assert gui.wait(timeout=5)==0
   except subprocess.TimeoutExpired:gui.kill();gui.wait();raise
 write([long(0,20,20)+b'\x40\x03xyz\x80\0\0\x14'+bytes(20),long(2,0,0)+b'\xc0'+bytes(6)+b'\x14'+bytes(20),handshake+early])
 assert len(rows('quic.length == 20',False))==2
 assert len(rows('quic.length == 32',False))==1
 bad=[x[:i] for x in [initial,handshake,early] for i in range(len(x))]
 bad.extend([long(3,8,8)+bytes(32),long(2,21,1)+b'\x20'+bytes(32),long(2,1,21)+b'\x20'+bytes(32),long(2,0,0)+b'\x13'+bytes(19),long(0,0,0)+b'\xff'*32,long(2,8,8)+b'\xff'*32,b'\xa0'+handshake[1:],handshake[:4]+b'\x02'+handshake[5:]])
 bad.extend([long(0,20,20)+b'\x40\x03xy',long(0,0,0)+b'\x03xyz',long(2,0,0)+b'\x80\0\0',long(1,0,0)+b'\xc0'+bytes(6)])
 write(bad);assert not rows('quic',False)
 print('PASS QUIC long headers and',len(bad),'negative cases')