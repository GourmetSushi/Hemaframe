"""Synthetic ICMPv6 only; no network access."""
import os,struct,subprocess,sys,tempfile
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
cli=Path(sys.argv[1]).resolve();base=(cli.parent/'demo.pcap').read_bytes()
fields='frame.number icmpv6.type icmpv6.code icmpv6.checksum icmpv6.echo.identifier icmpv6.echo.sequence_number icmpv6.mtu'.split()
def packet(i,msg):return struct.pack('<IIII',1,0,len(msg),len(msg))+msg
def ip6(data,ext=False):
 body=(bytes.fromhex('3a00000000000000') if ext else b'')+data
 return base[40:52]+bytes.fromhex('86dd60000000')+struct.pack('!HBB',len(body),60 if ext else 58,64)+bytes.fromhex('20010db8000000000000000000000001')+bytes.fromhex('20010db8000000000000000000000002')+body
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'icmp6.pcap'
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
 request=bytes.fromhex('80001234abcd0001');reply=bytes.fromhex('81005678abcd0001');mtu=bytes.fromhex('0200abcd00000500')
 write([ip6(request),ip6(reply,True),ip6(mtu)])
 expected=[b'1\t128\t0\t0x1234\t0xabcd\t1\t',b'2\t129\t0\t0x5678\t0xabcd\t1\t',b'3\t2\t0\t0xabcd\t\t\t1280']
 valid=p.read_bytes()
 v4=bytearray(base[40:74]);v4[23]=58;v4[16:18]=b'\x00\x1c'
 write([v4+request,ip6(request[:4])]);assert not subprocess.check_output([cli,p,'--analyze','icmpv6'],timeout=8)
 p.write_bytes(valid)
 assert rows('icmpv6')==expected
 expr='icmpv6.type == 129 && icmpv6.echo.identifier == 43981 && icmpv6.echo.sequence_number == 1'
 assert rows(expr)==expected[1:2]
 assert rows('icmpv6.mtu == 1280')==expected[2:]
 assert rows('icmpv6.echo.identifier != 0')==expected[:2]
 if '--cache' in sys.argv:
  subprocess.check_call([cli,'--save-index',p],timeout=10)
  match=subprocess.check_output([cli,'--indexed',p,expr],timeout=8).splitlines()
  assert len(match)==1 and match[0].startswith(b'2\t')
  flags=subprocess.check_output([cli,'--indexed',p,'icmpv6.mtu == 1280 && icmpv6.checksum == 43981 && icmpv6.code == 0'],timeout=8).splitlines()
  assert len(flags)==1 and flags[0].startswith(b'3\t')
 if '--desktop' in sys.argv:
  sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
  from ui_probe import attach,text,wait,u
  gui=subprocess.Popen([cli.parent/'Hemaframe.exe','--open',p],cwd=d);hwnd=None
  try:
   hwnd=attach(gui);wait(lambda:'3 shown' in text(hwnd))
   for ch in 'icmpv6.type == 129\r':assert u.PostMessageW(hwnd,258,ord(ch),0)
   wait(lambda:'1 shown' in text(hwnd) and 'Filter applied' in text(hwnd))
   import ctypes as c
   from ctypes import wintypes as wt
   rect=wt.RECT();assert u.GetClientRect(hwnd,c.byref(rect));w,h=rect.right,rect.bottom
   split=355 if w<1150 else w*38//100;stride=16 if w-split>=692 else 8
   def pos(at):return split+82+(at%stride)*27,h-242+24*(at//stride)
   def selected():
    g=c.windll.gdi32;dc=u.GetDC(hwnd);mem=g.CreateCompatibleDC(dc)
    bmp=g.CreateCompatibleBitmap(dc,w,h);old=g.SelectObject(mem,bmp)
    try:
     assert u.PrintWindow(hwnd,mem,3)
     return [i for i in range(70) if g.GetPixel(mem,*pos(i))==0x441fa6]
    finally:
     g.SelectObject(mem,old);g.DeleteObject(bmp);g.DeleteDC(mem);u.ReleaseDC(hwnd,dc)
   def pick(x,y,start,size):
    assert u.PostMessageW(hwnd,513,1,x+(y<<16))
    wait(lambda:selected()==list(range(start,start+size)))
   pick(80,h-242+3*30+5,66,2)
   pick(*pos(62),62,2)
   pick(*pos(65),64,2)
   pick(*pos(69),68,2)
   assert u.PostMessageW(hwnd,256,112,0);wait(lambda:'1 displayed' in text(hwnd) and 'frame 2' in text(hwnd))
   print('PASS desktop Echo Reply filter and frame attribution')
  finally:
   if hwnd:u.PostMessageW(hwnd,16,0,0)
   try:assert gui.wait(timeout=5)==0
   except subprocess.TimeoutExpired:gui.kill();gui.wait();raise
 write([ip6(bytes.fromhex('02000000ffffffff')+ip6(reply)[14:]),ip6(bytes.fromhex('8000000000000000')),ip6(bytes.fromhex('03010000')+bytes(4))])
 assert len(rows('icmpv6.mtu == 4294967295',False))==1
 assert len(rows('icmpv6.echo.identifier == 0 && icmpv6.echo.sequence_number == 0',False))==1
 assert not rows('icmpv6.echo.identifier == 43981',False)
 assert len(rows('icmpv6.code == 1',False))==1
 bad=[ip6(m[:i],ext) for m in [request,reply,mtu] for i in range(8) for ext in (False,True)]
 v4=bytearray(base[40:74]);v4[23]=58;v4[16:18]=b'\x00\x1c'
 bad.extend([v4+request,ip6(b'\x80\x01'+request[2:]),ip6(b'\x02\x01'+mtu[2:])])
 write(bad);assert not rows('icmpv6',False)
 print('PASS ICMPv6 metadata and',len(bad),'negative cases')