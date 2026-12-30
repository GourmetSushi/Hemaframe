"""Test native stream focus on a private, non-input Win32 desktop. Never switch desktops."""
import ctypes as c, subprocess, sys, time, uuid, tempfile, struct, os
from ctypes import wintypes as wt
from pathlib import Path
if not __debug__:raise RuntimeError('Assertions required')
u=c.WinDLL('user32',use_last_error=True)
if len(sys.argv)!=2 and sys.argv[2:]!=['--interleaved']:raise ValueError('Pass the path to Hemaframe.exe')
class Startup(c.Structure):
 _fields_=[('cb',wt.DWORD),('reserved',wt.LPWSTR),('desktop',wt.LPWSTR),('title',wt.LPWSTR),('dims',wt.DWORD*8),('show',wt.WORD),('count',wt.WORD),('rest',c.c_void_p*4)]
class Process(c.Structure):
 _fields_=[('process',wt.HANDLE),('thread',wt.HANDLE),('pid',wt.DWORD),('tid',wt.DWORD)]
name='HemaframeTest'+uuid.uuid4().hex
u.CreateDesktopW.restype=c.c_void_p;u.GetThreadDesktop.restype=c.c_void_p
k=c.WinDLL('kernel32',use_last_error=True)
original=c.c_void_p(u.GetThreadDesktop(k.GetCurrentThreadId()))
desktop=c.c_void_p(u.CreateDesktopW(name,None,None,0,0x00cf,None))
if not desktop or not u.SetThreadDesktop(desktop):raise c.WinError(c.get_last_error())
buf=c.create_unicode_buffer(128)
assert u.GetUserObjectInformationW(c.c_void_p(u.GetThreadDesktop(k.GetCurrentThreadId())),2,buf,c.sizeof(buf),None)
assert buf.value==name
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ui_probe import attach,text,wait
u.SetProcessDPIAware();g=c.WinDLL('gdi32');exe=Path(sys.argv[1]).resolve()
# Derive two interleaved four-frame streams from the packaged synthetic demo only.
extra='--interleaved' in sys.argv
args=[str(exe)]
if extra:
 temp=tempfile.TemporaryDirectory();fixture=Path(temp.name)/'streams.pcap'
 data=(exe.parent/'demo.pcap').read_bytes();pos=24;out=bytearray(data[:24])
 for j in range(6):
  n=struct.unpack_from('<I',data,pos+8)[0];record=bytearray(data[pos:pos+16+n]);pos+=16+n
  if j<2:continue
  out+=record
  offset=50 if j!=3 else 52
  assert record[offset:offset+2]==bytes.fromhex('c003');record[offset+1]=4
  out+=record
 fixture.write_bytes(out);args+=['--open',str(fixture)]
 if os.getenv('HF_TSHARK'):
  streams=subprocess.check_output([os.environ['HF_TSHARK'],'-n','-r',fixture,'-T','fields','-e','tcp.stream'],timeout=10).splitlines()
  assert streams==[b'0',b'1']*4,streams
  print('PASS TShark interleaved stream oracle',streams)
si=Startup(cb=c.sizeof(Startup),desktop=name);p=Process();h=None
assert si.desktop==name and si.cb==104
if not k.CreateProcessW(str(exe),c.create_unicode_buffer(subprocess.list2cmdline(args)),None,None,False,0x08004000,None,str(exe.parent),c.byref(si),c.byref(p)):raise c.WinError(c.get_last_error())
try:
 h=attach(p);wait(lambda:'8 shown' in text(h));time.sleep(.3)
 assert u.SetWindowPos(h,None,0,0,1024,768,0x14);time.sleep(.2)
 r=wt.RECT();assert u.GetClientRect(h,c.byref(r));w=r.right
 assert u.GetDpiForWindow(h)==96 and w>=900
 def send(m,k=0,v=0):assert u.PostMessageW(h,m,k,v)
 def mouse(x,y,m=513):send(m,int(m==513),x+(y<<16))
 def pixel(x,y):
  dc=u.GetDC(h);assert dc
  mem=g.CreateCompatibleDC(dc);bmp=g.CreateCompatibleBitmap(dc,w,r.bottom);old=g.SelectObject(mem,bmp)
  try:
   assert u.PrintWindow(h,mem,3)
   return g.GetPixel(mem,x,y)
  finally:g.SelectObject(mem,old);g.DeleteObject(bmp);g.DeleteDC(mem);u.ReleaseDC(h,dc)
 def row(i):return 150+(i-1)*28
 def select(i):mouse(96,row(i)+10);time.sleep(.2)
 def peer(i):return pixel(7,row(i)+8)==0xc6d66b
 def check(ids):
  time.sleep(.25);actual=[i for i in range(1,9) if peer(i)]
  if actual!=ids:
   print('colors',[(i,hex(pixel(7,row(i)+8))) for i in range(1,9)])
  assert actual==ids,(actual,ids,text(h));assert '8 shown' in text(h)
 if extra:
  def selected(i):
   time.sleep(.2);assert pixel(1,row(i)+8)==0x8d75ff,(i,text(h))
  pin=lambda:mouse(w-190,r.bottom-266)
  select(1);check([3,5,7]);pin();select(2);check([1,3,5,7]);selected(2)
  mouse(w-35,r.bottom-266);selected(3);send(256,36);selected(1);send(256,36);selected(7);send(256,35);selected(1)
  def apply(expr,count):
   send(258,27)
   for ch in expr:send(258,ord(ch))
   send(258,13);wait(lambda:f'/    {count} shown' in text(h));time.sleep(.2)
  apply('tcp.stream == 1',4);send(256,35);wait(lambda:'No visible' in text(h));assert not any(peer(i) for i in range(1,5))
  apply('udp',0);send(256,35);wait(lambda:'No visible' in text(h))
  send(258,27);time.sleep(.3);select(4);check([1,3,5,7]);mouse(w-111,r.bottom-266);selected(3)
  pin();select(2);check([4,6,8]);send(258,16);select(1);check([2,4,6,8]);send(256,123);check([])
  send(256,123);check([3,5,7]);pin();mouse(w-280,22);time.sleep(.35);select(1);check([])
  pin();wait(lambda:'Select a TCP packet' in text(h));select(3);check([4,5,6,7,8])
  print('PASS two interleaved streams, reverse path, wrap, excluded/empty views, unpin, file reset');sys.exit(0)
 select(6);check([3,4,5,7,8]);select(2);check([])
 select(3);check([4,5,6,7,8]);mouse(w-260,80);check([]);send(256,123);check([4,5,6,7,8])
 for ch in 'tcp':send(258,ord(ch))
 send(258,13);wait(lambda:'6 shown' in text(h));time.sleep(.2)
 assert sum(peer(i) for i in range(1,7))==5
 send(256,123);time.sleep(.25);assert '6 shown' in text(h) and not any(peer(i) for i in range(1,7))
 send(256,123);send(258,27);wait(lambda:'8 shown' in text(h));select(6);send(256,117);time.sleep(.3)
 assert pixel(7,row(4)+8)==0x616700;print('PASS selected TCP context, UDP isolation, F12, mouse, filters and light theme')

finally:
 if h:u.PostMessageW(h,16,0,0)
 handle=c.c_void_p(p.process);done=k.WaitForSingleObject(handle,3000)==0
 if not done:k.TerminateProcess(handle,1);k.WaitForSingleObject(handle,2000)
 k.CloseHandle(c.c_void_p(p.thread));k.CloseHandle(handle)
 u.SetThreadDesktop(original);u.CloseDesktop(desktop)
 if extra:temp.cleanup()
 assert done
