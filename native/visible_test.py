"""Interactive Windows desktop only: check presented pixels BEFORE requesting any repaint."""
import ctypes as c, subprocess, sys, time
from ctypes import wintypes as wt
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ui_probe import attach, text, wait, u, windows
if not __debug__: raise RuntimeError('Run without -O')
u.SetProcessDPIAware()
g=c.windll.gdi32
exe=Path(sys.argv[1]).resolve()
p=subprocess.Popen([exe],cwd=exe.parent); hwnd=None
try:
 hwnd=attach(p);wait(lambda:'8 shown' in text(hwnd))
 def check(stage,light=False):
  assert u.SetWindowPos(hwnd,c.c_void_p(-1),0,0,0,0,0x13)
  time.sleep(.45);c.windll.dwmapi.DwmFlush()
  rect=wt.RECT();assert u.GetClientRect(hwnd,c.byref(rect));w,h=rect.right,rect.bottom
  pt=wt.POINT();assert u.ClientToScreen(hwnd,c.byref(pt))
  pct=max(100,min((u.GetDpiForWindow(hwnd)*100+48)//96,w*100//900,h*100//540))
  points=[(6,10),(w-140*pct//100,20*pct//100),(8,80*pct//100),(10,h-110*pct//100)]
  dc=u.GetDC(0)
  try:
   colors=[]
   for x,y in points:
    at=wt.POINT(pt.x+x,pt.y+y)
    assert u.GetAncestor(u.WindowFromPoint(at),2)==hwnd,'test window obscured'
    colors.append(g.GetPixel(dc,at.x,at.y))
  finally:u.ReleaseDC(0,dc)
  print(stage,w,h,[hex(v) for v in colors])
  return colors==([0xffffff,0x461eb8,0xf8f5f3,0xffffff] if light else [0x281e18,0x461eb8,0x1d1511,0x281e18])
 good=check('launch')
 if good and '--screen' in sys.argv:
  from PIL import ImageGrab
  rect=wt.RECT();assert u.GetClientRect(hwnd,c.byref(rect))
  pt=wt.POINT();assert u.ClientToScreen(hwnd,c.byref(pt))
  ImageGrab.grab(bbox=(pt.x,pt.y,pt.x+rect.right,pt.y+rect.bottom)).save(sys.argv[sys.argv.index('--screen')+1])
 if '--diagnose' in sys.argv:
  print('child',windows(hwnd));dc=u.GetDC(hwnd);mem=g.CreateCompatibleDC(dc);bmp=g.CreateCompatibleBitmap(dc,1304,771);old=g.SelectObject(mem,bmp)
  try:
   assert u.PrintWindow(hwnd,mem,3);print('PrintWindow capture button',hex(g.GetPixel(mem,1164,20)))
  finally:g.SelectObject(mem,old);g.DeleteObject(bmp);g.DeleteDC(mem);u.ReleaseDC(hwnd,dc)
  u.RedrawWindow(windows(hwnd)[0],0,0,0x105);check('child repaint')
 u.RedrawWindow(hwnd,0,0,0x145);good=check('parent repaint') and good
 assert u.MoveWindow(hwnd,20,20,1040,690,1);good=check('resize') and good
 u.ShowWindow(hwnd,6);time.sleep(.25);u.ShowWindow(hwnd,9);good=check('restore') and good
 assert u.PostMessageW(hwnd,256,117,0);time.sleep(.35)
 assert check('light theme',True), 'theme did not change'
 assert u.PostMessageW(hwnd,256,117,0);good=check('dark theme') and good
 assert good,'missing visible workspace'
finally:
 if hwnd:u.PostMessageW(hwnd,16,0,0)
 try:assert p.wait(timeout=4)==0
 except subprocess.TimeoutExpired:p.kill();p.wait();raise