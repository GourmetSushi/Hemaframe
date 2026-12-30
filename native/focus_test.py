"""Test native stream focus on a private, non-input Win32 desktop. Never switch desktops."""
import ctypes as c, subprocess, sys, time, uuid
from ctypes import wintypes as wt
from pathlib import Path
if not __debug__:raise RuntimeError('Assertions required')
u=c.WinDLL('user32',use_last_error=True)
if len(sys.argv)!=2:raise ValueError('Pass the path to Hemaframe.exe')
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
si=Startup(cb=c.sizeof(Startup),desktop=name);p=Process();h=None
assert si.desktop==name and si.cb==104
if not k.CreateProcessW(str(exe),c.create_unicode_buffer(subprocess.list2cmdline([str(exe)])),None,None,False,0x08004000,None,str(exe.parent),c.byref(si),c.byref(p)):raise c.WinError(c.get_last_error())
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
 assert done
