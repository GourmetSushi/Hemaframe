"""Synthetic DHCPv4 only; no network access."""
import os,struct,subprocess,sys,tempfile
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
cli=Path(sys.argv[1]).resolve();base=(cli.parent/'demo.pcap').read_bytes()
fields='frame.number dhcp.type dhcp.hw.type dhcp.hw.len dhcp.hops dhcp.id dhcp.flags dhcp.option.dhcp'.split()
def packet(i,msg):
 h=bytearray(base[40:82]);struct.pack_into('!H',h,16,len(msg)+28)
 a,b=(67,68) if msg[:1]==b'\2' else (68,67)
 struct.pack_into('!HHH',h,34,a,b,len(msg)+8)
 return struct.pack('<IIII',1,0,len(h)+len(msg),len(h)+len(msg))+h+msg
def boot(op,kind,hops=0,xid=0xdeadbeef):
 return struct.pack('!BBBBIHH',op,1,6,hops,xid,0,0x8000)+bytes(224)+bytes.fromhex('63825363 3501')+bytes([kind,255])
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'dhcp.pcap'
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
 discover=boot(1,1);offer=boot(2,2,1);request=boot(1,3,0,1)
 bad=[discover[:i] for i in range(len(discover))]+[discover[:-1]+bytes.fromhex(x) for x in ['370300ff','350102ff','34','340103ff','ff01']]+[boot(1,0),boot(2,255),boot(3,1),discover[:2]+b'\x11'+discover[3:],discover[:236]+bytes(4)+discover[240:]]
 # Same ports and message over IPv6 must remain UDP, even after cache restore.
 udp=packet(0,discover)[50:]
 v6=base[40:52]+bytes.fromhex('86dd60000000')+struct.pack('!HBB',len(udp),17,64)+bytes.fromhex('20010db8000000000000000000000001')+bytes.fromhex('20010db8000000000000000000000002')+udp
 v6path=Path(d)/'v6.pcap';v6path.write_bytes(base[:24]+struct.pack('<IIII',1,0,len(v6),len(v6))+v6)
 def check_v6(mode):
  def ids(expr):return subprocess.check_output(([cli,mode,v6path,expr] if mode=='--indexed' else [cli,v6path,mode,expr]),timeout=8).splitlines()
  data=ids('ipv6 && udp.port == 67');assert len(data)==1 and data[0].split(b'\t')[3]==b'UDP',data
  assert not ids('dhcp') and not ids('dhcp.option.dhcp == 1')
 check_v6('--analyze')
 if '--cache' in sys.argv:
  subprocess.check_call([cli,'--save-index',v6path],timeout=10);check_v6('--indexed')
 write(bad)
 old=subprocess.check_output([cli,p,'--analyze','dhcp'],timeout=10).splitlines()
 assert not old,old[:10]
 write([discover[:-1]+bytes.fromhex('003703010306ff0000'),boot(1,8,255,0xffffffff)])
 assert len(rows('dhcp',False))==2
 assert len(rows('dhcp.id == 4294967295',False))==1
 write([discover,offer,request])
 expected=[b'1\t1\t0x01\t6\t0\t0xdeadbeef\t0x8000\t1',b'2\t2\t0x01\t6\t1\t0xdeadbeef\t0x8000\t2',b'3\t1\t0x01\t6\t0\t0x00000001\t0x8000\t3']
 assert rows('dhcp')==expected
 expr='dhcp.option.dhcp == 2 && dhcp.type == 2 && dhcp.hops == 1 && dhcp.id == 3735928559'
 assert rows(expr)==expected[1:2]
 assert rows('dhcp.hw.type == 1 && dhcp.hw.len == 6 && dhcp.flags == 32768')==expected
 if '--cache' in sys.argv:
  subprocess.check_call([cli,'--save-index',p],timeout=10)
  match=subprocess.check_output([cli,'--indexed',p,expr],timeout=8).splitlines()
  assert len(match)==1 and match[0].startswith(b'2\t')
  flags=subprocess.check_output([cli,'--indexed',p,'dhcp.id == 1 && dhcp.flags == 32768 && dhcp.hw.len == 6 && dhcp.hw.type == 1'],timeout=8).splitlines()
  assert len(flags)==1 and flags[0].startswith(b'3\t')
 if '--desktop' in sys.argv:
  sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
  from ui_probe import attach,text,wait,u
  gui=subprocess.Popen([cli.parent/'Hemaframe.exe','--open',p],cwd=d);hwnd=None
  try:
   hwnd=attach(gui);wait(lambda:'3 shown' in text(hwnd))
   for ch in 'dhcp.option.dhcp == 2\r':assert u.PostMessageW(hwnd,258,ord(ch),0)
   wait(lambda:'1 shown' in text(hwnd) and 'Filter applied' in text(hwnd))
   assert u.PostMessageW(hwnd,256,112,0);wait(lambda:'1 displayed' in text(hwnd) and 'frame 2' in text(hwnd))
   print('PASS desktop DHCP Offer filter and frame attribution')
  finally:
   if hwnd:u.PostMessageW(hwnd,16,0,0)
   try:assert gui.wait(timeout=5)==0
   except subprocess.TimeoutExpired:gui.kill();gui.wait();raise
 print('PASS DHCP metadata and',len(bad),'unsupported or malformed messages')