"""Check native hit testing and system Close on a fresh demo process."""
import ctypes as c, subprocess, sys, time
from ctypes import wintypes as wt
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ui_probe import attach,text,wait,u,send,windows
if not __debug__:raise RuntimeError('Assertions required')
u.SetProcessDPIAware()
exe=Path(sys.argv[1]).resolve();p=subprocess.Popen([exe],cwd=exe.parent);h=None
try:
 h=attach(p);wait(lambda:'8 shown' in text(h));time.sleep(.25)
 # Explorer uses the executable resource; the taskbar can use WM_GETICON.
 assert c.windll.shell32.ExtractIconExW(str(exe),-1,None,None,0)==1,'Missing EXE icon group'
 small,big=[send(h,0x7f,size,0) for size in (0,1)]
 assert small and big and small!=big, 'Missing small or large window icon'
 class IconInfo(c.Structure):
  _fields_=[('icon',wt.BOOL),('x',wt.DWORD),('y',wt.DWORD),('mask',wt.HANDLE),('color',wt.HANDLE)]
 g=c.windll.gdi32
 for handle,side in [(small,16),(big,32)]:
  info=IconInfo();assert u.GetIconInfo(c.c_void_p(handle),c.byref(info))
  try:
   # Win64 BITMAP starts with type, width, height (LONGs).
   bitmap=(c.c_long*8)()
   assert g.GetObjectW(c.c_void_p(info.color),c.sizeof(bitmap),bitmap)
   assert bitmap[1:3]==[side,side],bitmap[1:3]
  finally:
   for obj in (info.mask,info.color):
    if obj:g.DeleteObject(c.c_void_p(obj))
 print('PASS Explorer resource and 16/32 px window icons')
 r=wt.RECT();assert u.GetWindowRect(h,c.byref(r))
 origin=wt.POINT();assert u.ClientToScreen(h,c.byref(origin))
 def hit(hwnd,x,y):return c.c_ssize_t(send(hwnd,0x84,0,((y&65535)<<16)|(x&65535))).value
 child=windows(h)[0];x,y=origin.x+220,origin.y+25
 client=wt.RECT();assert u.GetClientRect(h,c.byref(client))
 # The native resize frame remains, but there must be no second caption.
 assert 0 <= origin.y-r.top < u.GetSystemMetrics(4), (origin.y,r.top)
 assert hit(child,x,y)==-1 and hit(h,x,y)==1
 assert hit(h,r.left+1,r.top+100)==10
 def press(offset):
  assert u.GetClientRect(h,c.byref(client))
  pos=client.right-offset+(24<<16)
  for msg in (513,514):assert u.PostMessageW(h,msg,int(msg==513),pos)
 if '--sync' in sys.argv:send(h,16,0,0)
 else:
  press(66);wait(lambda:u.IsZoomed(h));time.sleep(.25)
  press(66);wait(lambda:not u.IsZoomed(h));time.sleep(.25)
  press(110);wait(lambda:u.IsIconic(h));u.ShowWindow(h,9);wait(lambda:not u.IsIconic(h));time.sleep(.25)
  press(22)
 assert p.wait(timeout=4)==0
 print('PASS single caption, edge resize, transparency and', 'sync close' if '--sync' in sys.argv else 'maximize, restore, minimize and client Close')
finally:
 if p.poll() is None:
  if h and u.IsWindow(h):u.PostMessageW(h,16,0,0)
  try:p.wait(timeout=2)
  except subprocess.TimeoutExpired:p.kill();p.wait()