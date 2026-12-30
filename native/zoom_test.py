"""Windows interactive desktop: use the bundled synthetic trace only."""
import ctypes as c, subprocess, sys, time
from ctypes import wintypes as wt
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ui_probe import attach,text,wait,u
if not __debug__:raise RuntimeError('Assertions required')
u.SetProcessDPIAware(); g=c.windll.gdi32
exe=Path(sys.argv[1]).resolve(); p=subprocess.Popen([exe],cwd=exe.parent); hwnd=None
try:
 hwnd=attach(p);wait(lambda:'8 shown' in text(hwnd))
 def resize(w,h):
  r=wt.RECT();f=wt.RECT();assert u.GetClientRect(hwnd,c.byref(r)) and u.GetWindowRect(hwnd,c.byref(f))
  assert u.SetWindowPos(hwnd,c.c_void_p(-1),0,0,w+f.right-f.left-r.right,h+f.bottom-f.top-r.bottom,16)
  time.sleep(.35);assert u.GetClientRect(hwnd,c.byref(r)) and (r.right,r.bottom)==(w,h),(r.right,r.bottom,w,h)
 def send(m,k,v=0):
  assert u.PostMessageW(hwnd,m,k,v);time.sleep(.32);c.windll.dwmapi.DwmFlush()
 def point(x,y):return round(x*scale/100),round(y*scale/100)
 def pixel(x,y,expected):
  pt=wt.POINT(*point(x,y));assert u.ClientToScreen(hwnd,c.byref(pt))
  assert u.GetAncestor(u.WindowFromPoint(pt),2)==hwnd
  dc=u.GetDC(0)
  try:color=g.GetPixel(dc,pt.x,pt.y)
  finally:u.ReleaseDC(0,dc)
  assert color==expected,(scale,x,y,hex(color),hex(expected))
 def click(x,y):
  a,b=point(x,y);send(513,1,a+(b<<16))
 for scale in (125,150,200,100):
  if scale==200:
   resize(1710,1026)
  else:resize(10*scale,6*scale)
  send(256,121)
  if '--screen' in sys.argv and scale==150:
   from PIL import ImageGrab
   pt=wt.POINT();assert u.ClientToScreen(hwnd,c.byref(pt))
   ImageGrab.grab(bbox=(pt.x,pt.y,pt.x+1500,pt.y+900)).save(sys.argv[sys.argv.index('--screen')+1])
  if scale==200:
   scale=190
   pixel(760,20,0x461eb8);pixel(21,18,0x8d75ff)
   click(490,24);pixel(6,10,0xffffff);click(490,24);pixel(6,10,0x281e18)
   print('PASS 200% request capped to 190% narrow layout');continue
  pixel(860,20,0x461eb8);pixel(21,18,0x8d75ff)
  click(590,24);pixel(6,10,0xffffff);click(590,24);pixel(6,10,0x281e18)
  click(447+2*27,358+4*24+6);pixel(16,358+3*30+7,0x362541)
  click(447+4*27,358+4*24+6);pixel(16,358+4*30+7,0x362541)
  print('PASS visible scale, theme hit and TCP byte-to-field',scale)
 send(260,121);send(256,121);resize(917,554);scale=101
 pixel(770,20,0x461eb8)
 print('PASS fit cap')
finally:
 if hwnd:u.PostMessageW(hwnd,16,0,0)
 try:assert p.wait(timeout=4)==0
 except subprocess.TimeoutExpired:p.kill();p.wait();raise