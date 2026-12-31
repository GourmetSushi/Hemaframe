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