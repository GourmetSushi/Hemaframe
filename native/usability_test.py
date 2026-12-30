"""Interactive Windows: hover, leave, setup presets, cancel. Never start capture."""
import ctypes as c, subprocess, sys, time
from ctypes import wintypes as wt
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ui_probe import attach,text,wait,u
if not __debug__:raise RuntimeError('Assertions required')
u.SetProcessDPIAware();g=c.WinDLL('gdi32');exe=Path(sys.argv[1]).resolve()
p=subprocess.Popen([exe],cwd=exe.parent);h=None
try:
 h=attach(p);wait(lambda:'8 shown' in text(h));time.sleep(.3)
 assert u.SetWindowPos(h,c.c_void_p(-1),0,0,0,0,0x13);time.sleep(.2)
 r=wt.RECT();assert u.GetClientRect(h,c.byref(r));w=r.right
 assert u.GetDpiForWindow(h)==96 and w>=900
 def send(m,k=0,v=0):assert u.PostMessageW(h,m,k,v)
 def mouse(x,y,m=513):send(m,int(m==513),x+(y<<16))
 def pixel(x,y):
  a=wt.POINT(x,y);assert u.ClientToScreen(h,c.byref(a));assert u.WindowFromPoint(a)==h
  dc=u.GetDC(0)
  try:return g.GetPixel(dc,a.x,a.y)
  finally:u.ReleaseDC(0,dc)
 def shot(name):
  if len(sys.argv)<3:return
  from PIL import ImageGrab
  a=wt.POINT();assert u.ClientToScreen(h,c.byref(a));time.sleep(.2)
  assert all(u.WindowFromPoint(wt.POINT(a.x+x,a.y+y))==h for x in range(0,w,16) for y in range(0,r.bottom,16))
  ImageGrab.grab((a.x,a.y,a.x+w,a.y+r.bottom)).save(sys.argv[2]+name+'.png')
 # Move only our test window under a stationary pointer. WM_MOUSEMOVE can be
 # regenerated at the actual pointer when Windows replaces the bitmap.
 wr=wt.RECT();assert u.GetWindowRect(h,c.byref(wr));pt=wt.POINT();assert u.GetCursorPos(c.byref(pt))
 origin=wt.POINT();assert u.ClientToScreen(h,c.byref(origin))
 target=w-65
 def position(dx,dy):
  assert u.SetWindowPos(h,c.c_void_p(-1),dx,dy,0,0,0x11);time.sleep(.35)
 position(wr.left+pt.x-origin.x-target,wr.top+pt.y-origin.y-22)
 mouse(target,22,512);time.sleep(.35)
 assert pixel(w-138,18)==0x582bd3,'Capture did not highlight'
 position(wr.left,wr.top);send(675);time.sleep(.15);assert pixel(w-138,18)==0x461eb8
 shot('demo')
 for ch in 'tcp':send(258,ord(ch))
 send(258,13);wait(lambda:'6 shown' in text(h));mouse(w-76,80);wait(lambda:'8 shown' in text(h))
 mouse(w-70,25);wait(lambda:'Capture setup' in text(h));shot('start')
 send(256,116);wait(lambda:'Choose what to save' in text(h))
 for x,rule in [(240,'port 53'),(400,'tcp port 443'),(560,'icmp or icmp6')]:
  mouse(x,185);wait(lambda:text(h).endswith('Save: '+rule));assert 'RECORDING' not in text(h)
 shot('preset');mouse(715,185);wait(lambda:'Capture setup' in text(h) and 'Save:' not in text(h))
 mouse(565,330);wait(lambda:'Offline' in text(h));print('PASS hover, leave, clear, empty guard, presets and cancel')
finally:
 if h:u.PostMessageW(h,16,0,0)
 try:p.wait(timeout=3)
 except subprocess.TimeoutExpired:p.kill();p.wait();raise
