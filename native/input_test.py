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
 r=wt.RECT();assert u.GetWindowRect(h,c.byref(r))
 origin=wt.POINT();assert u.ClientToScreen(h,c.byref(origin))
 def hit(hwnd,x,y):return c.c_ssize_t(send(hwnd,0x84,0,((y&65535)<<16)|(x&65535))).value
 child=windows(h)[0];x,y=origin.x+220,origin.y+25
 results=[hit(child,x,y),hit(h,x,y),hit(h,r.left+235,origin.y-15),hit(h,r.right-27,origin.y-15)]
 print('bitmap, workspace, caption, X:',results,'enabled',u.IsWindowEnabled(h))
 if '--route' in sys.argv:
  assert u.SetWindowPos(h,c.c_void_p(-1),0,0,0,0,0x13);time.sleep(.25)
  for a,b in [(x,y),(r.right-27,origin.y-15)]:
   target=u.WindowFromPoint(wt.POINT(a,b))
   assert target==h,(target,h)
  print('Windows routes workspace and X to the main window')
 if '--sync' in sys.argv:send(h,16,0,0)
 else:assert u.PostMessageW(h,0x112,0xf060,0)
 try:p.wait(timeout=2)
 except subprocess.TimeoutExpired:print('system close hung; window still exists:',u.IsWindow(h))
 assert results==[-1,1,2,20] and p.poll()==0,(results,p.poll())
finally:
 if p.poll() is None:
  if h and u.IsWindow(h):u.PostMessageW(h,16,0,0)
  try:p.wait(timeout=2)
  except subprocess.TimeoutExpired:p.kill();p.wait()
