"""Only generated, unencrypted Hello messages. No sockets, key material or real sessions."""
import os,struct,subprocess,sys,tempfile
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
cli=Path(sys.argv[1]).resolve();base=(cli.parent/'demo.pcap').read_bytes()
fields='frame.number tls.record.content_type tls.record.version tls.record.length tls.handshake.type tls.handshake.length tls.handshake.version tls.handshake.session_id_length'.split()
def word(n):return n.to_bytes(2,'big')
def record(kind,data):
 msg=bytes([kind])+len(data).to_bytes(3,'big')+data
 return b'\x16\x03\x03'+word(len(msg))+msg
def packet(msg,server=False):
 h=bytearray(base[214:268]);assert len(h)==54
 if server:h[26:30],h[30:34]=h[30:34],h[26:30]
 h[34:38]=struct.pack('!HH',443,49155) if server else struct.pack('!HH',49155,443)
 h[47]=24;h[16:18]=word(40+len(msg));h+=msg
 return struct.pack('<IIII',1,0,len(h),len(h))+h
prefix=b'\x03\x03'+bytes(range(32))
client=prefix+bytes.fromhex('00 0002 c02f 01 00 0004 0017 0000')
server=prefix+bytes.fromhex('02 0102 c02f 00 0004 0017 0000')
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'hello.pcap';p.write_bytes(base[:24]+packet(record(1,client))+packet(record(2,server),True))
 def rows(expr,compare=True):
  args=['-Y',expr,'-T','fields']+[a for f in fields for a in ('-e',f)]
  if compare and len(sys.argv)>2 and not sys.argv[2].startswith('--'):
   expected=subprocess.check_output([sys.argv[2],'-nr',p,*args],timeout=8).splitlines()
   print('TShark',expr,expected)
  actual=subprocess.check_output([cli,p,*args],timeout=8).splitlines()
  if compare and len(sys.argv)>2 and not sys.argv[2].startswith('--'):assert expected==actual,(expected,actual)
  return actual
 expected=[b'1\t22\t0x0303\t51\t1\t47\t0x0303\t0',b'2\t22\t0x0303\t50\t2\t46\t0x0303\t2']
 assert rows('tls')==expected
 assert rows('tls.handshake.type == 2')==expected[1:]
 assert rows('tls.handshake.session_id_length == 0')==expected[:1]
 assert rows('tls.record.length in {50, 51}')==expected
 if '--cache' in sys.argv:
  subprocess.check_call([cli,'--save-index',p],timeout=10)
  for row in expected:
   cells=row.split(b'\t')
   query=' && '.join(f'{field} == {int(value,0)}' for field,value in zip(fields[1:],cells[1:]))
   match=subprocess.check_output([cli,'--indexed',p,query],timeout=8).splitlines()
   assert len(match)==1 and match[0].startswith(cells[0]+b'\t'),(query,match)
 if '--desktop' in sys.argv:
  sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
  from ui_probe import attach,text,wait,u
  gui=subprocess.Popen([cli.parent/'Hemaframe.exe','--open',p],cwd=d);hwnd=None
  try:
   hwnd=attach(gui);wait(lambda:'2 shown' in text(hwnd))
   for ch in 'tls.handshake.type == 2\r':assert u.PostMessageW(hwnd,258,ord(ch),0)
   wait(lambda:'1 shown' in text(hwnd) and 'Filter applied' in text(hwnd))
   assert u.PostMessageW(hwnd,256,112,0);wait(lambda:'1 displayed' in text(hwnd) and 'frame 2' in text(hwnd))
   print('PASS desktop ServerHello filter and frame attribution')
  finally:
   if hwnd:u.PostMessageW(hwnd,16,0,0)
   try:assert gui.wait(timeout=5)==0
   except subprocess.TimeoutExpired:gui.kill();gui.wait();raise
 bad=[]
 for kind,data in [(1,client),(2,server)]:
  msg=record(kind,data)
  bad.extend(msg[:i] for i in range(len(msg)))
  bad.extend(record(kind,data[:i]) for i in range(len(data)) if i!=len(data)-6)
  bad.extend([record(kind,data[:34]+b'\x21'+data[35:]),record(kind,data[:-1]+b'\x01'),record(kind,data[:-6]+bytes.fromhex('00080017000000170000')),msg[:6]+b'\xff\xff\xff'+msg[9:]])
 bad.extend(record(1,client[:35]+bytes.fromhex(x)) for x in ['0000 0100','0001 00 0100','0002 c02f 00','0002 c02f 01 00 ffff'])
 p.write_bytes(base[:24]+b''.join(packet(x) for x in bad))
 assert not rows('tls.handshake.type',False)
 print('PASS TLS Hello field comparisons and',len(bad),'unsupported or incomplete messages')