"""Synthetic Ethernet/IPv4 ARP only; no network access."""
import os,struct,subprocess,sys,tempfile
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
cli=Path(sys.argv[1]).resolve();base=(cli.parent/'demo.pcap').read_bytes()
fields='frame.number arp.hw.type arp.proto.type arp.hw.size arp.proto.size arp.opcode arp.src.proto_ipv4 arp.dst.proto_ipv4'.split()
def packet(i,msg):return struct.pack('<IIII',1,0,len(msg),len(msg))+msg
def arp(op,tag=b''):
 a=bytes.fromhex('020000000001c0000201');b=bytes.fromhex('020000000002c0000202')
 return base[40:52]+tag+bytes.fromhex('0806000108000604')+struct.pack('!H',op)+(b+a if op==2 else a+bytes(6)+b[6:])
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'arp.pcap'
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
 req=arp(1);reply=arp(2,bytes.fromhex('8100000b'));stack=arp(1,bytes.fromhex('88a800018100000b'))
 write([req,reply,stack])
 expected=[b'1\t1\t0x0800\t6\t4\t1\t192.0.2.1\t192.0.2.2',b'2\t1\t0x0800\t6\t4\t2\t192.0.2.2\t192.0.2.1',b'3\t1\t0x0800\t6\t4\t1\t192.0.2.1\t192.0.2.2']
 assert rows('arp')==expected
 expr='arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.2 && arp.dst.proto_ipv4 == 192.0.2.0/24'
 assert rows(expr)==expected[1:2]
 assert rows('arp.hw.type == 1 && arp.proto.type == 2048 && arp.hw.size == 6 && arp.proto.size == 4')==expected
 assert rows('arp.src.proto_ipv4 != 192.0.2.1')==expected[1:2]
 assert not rows('ip.src')
 if '--cache' in sys.argv:
  subprocess.check_call([cli,'--save-index',p],timeout=10)
  match=subprocess.check_output([cli,'--indexed',p,expr],timeout=8).splitlines()
  assert len(match)==1 and match[0].startswith(b'2\t')
  flags=subprocess.check_output([cli,'--indexed',p,'arp.hw.type == 1 && arp.proto.type == 2048 && arp.hw.size == 6'],timeout=8).splitlines()
  assert len(flags)==3
 if '--desktop' in sys.argv:
  sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
  from ui_probe import attach,text,wait,u
  gui=subprocess.Popen([cli.parent/'Hemaframe.exe','--open',p],cwd=d);hwnd=None
  try:
   hwnd=attach(gui);wait(lambda:'3 shown' in text(hwnd))
   for ch in 'arp.opcode == 2\r':assert u.PostMessageW(hwnd,258,ord(ch),0)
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
     return [i for i in range(46) if g.GetPixel(mem,*pos(i))==0x441fa6]
    finally:
     g.SelectObject(mem,old);g.DeleteObject(bmp);g.DeleteDC(mem);u.ReleaseDC(hwnd,dc)
   def pick(x,y,start,size):
    assert u.PostMessageW(hwnd,513,1,x+(y<<16))
    wait(lambda:selected()==list(range(start,start+size)))
   pick(80,h-242+3*30+5,32,4)
   pick(*pos(24),24,2)
   pick(*pos(43),42,4)
   assert u.PostMessageW(hwnd,256,112,0);wait(lambda:'1 displayed' in text(hwnd) and 'frame 2' in text(hwnd))
   print('PASS desktop ARP Reply filter and frame attribution')
  finally:
   if hwnd:u.PostMessageW(hwnd,16,0,0)
   try:assert gui.wait(timeout=5)==0
   except subprocess.TimeoutExpired:gui.kill();gui.wait();raise
 bad=[m[:i] for m in (req,reply,stack) for i in range(1,len(m))]
 bad.extend(req[:i]+bytes([req[i]^1])+req[i+1:] for i in range(12,20))
 write(bad);assert not rows('arp',False)
 print('PASS ARP addressing, VLANs and',len(bad),'negative cases')