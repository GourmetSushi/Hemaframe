"""Exercise opt-in pane persistence on disposable hosted Windows machines only."""
import ctypes as c, os, subprocess, sys, time, winreg
from pathlib import Path
from ctypes import wintypes as wt
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ui_probe import attach,text,wait,u
if not __debug__ or os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted':
    raise SystemExit('Requires a disposable hosted runner')
exe=Path(sys.argv[1]).resolve()
u.SetProcessDPIAware()
key=r'Software\Hemaframe'
try:
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key) as k:
        winreg.QueryValueEx(k,'LayoutV1')
except FileNotFoundError:pass
else:raise AssertionError('Refuse to replace an existing profile')
for phase in ('save','restore'):
    p=subprocess.Popen([exe],cwd=exe.parent);h=None
    try:
        h=attach(p);wait(lambda:'8 shown' in text(h))
        assert u.SetWindowPos(h,None,0,0,1024,768,0x14);time.sleep(.3)
        def post(msg,v):assert u.PostMessageW(h,msg,v,0)
        def layout():
            post(258,12);wait(lambda:'Workspace layout' in text(h))
        if phase=='save':
            layout();post(256,51);wait(lambda:'Wide fields' in text(h))
        else:
            rect=wt.RECT();assert u.GetClientRect(h,c.byref(rect))
            g=c.WinDLL('gdi32');dc=u.GetDC(h);mem=g.CreateCompatibleDC(dc)
            bmp=g.CreateCompatibleBitmap(dc,rect.right,rect.bottom);old=g.SelectObject(mem,bmp)
            try:
                assert u.PrintWindow(h,mem,3)
                assert g.GetPixel(mem,(rect.right*490+500)//1000,rect.bottom-160)==0x443830
            finally:
                g.SelectObject(mem,old);g.DeleteObject(bmp);g.DeleteDC(mem);u.ReleaseDC(h,dc)
            layout();post(256,49);wait(lambda:'Balanced' in text(h))
        layout();post(256,83);wait(lambda:'Layout saved' in text(h))
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key) as k:
            assert winreg.QueryValueEx(k,'LayoutV1') == (490 if phase=='save' else 0,winreg.REG_DWORD)
            assert winreg.QueryInfoKey(k)[1]==1
    finally:
        if h:u.PostMessageW(h,16,0,0)
        try:assert p.wait(timeout=4)==0
        except subprocess.TimeoutExpired:p.kill();p.wait();raise
print('PASS save, restart, rendered split, balanced reset, one DWORD only')
