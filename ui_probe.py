"""Bounded Win32 messages scoped to a single test process."""
from desktop_gate import require_desktop
require_desktop()
import ctypes as c,time
p=main=None
u=c.WinDLL('user32'); cb=c.WINFUNCTYPE(c.c_bool,c.c_void_p,c.c_void_p)
u.SendMessageTimeoutW.argtypes=[c.c_void_p,c.c_uint,c.c_size_t,c.c_void_p,c.c_uint,c.c_uint,c.POINTER(c.c_size_t)]
def send(h,msg,wp,lp):
 result=c.c_size_t()
 if not u.SendMessageTimeoutW(h,msg,wp,lp,34,1500,c.byref(result)):raise TimeoutError('Unresponsive UI')
 return result.value
def windows(parent=None):
 found=[]
 def visit(h,_):
  pid=c.c_ulong();u.GetWindowThreadProcessId(h,c.byref(pid))
  if pid.value==p.pid and u.IsWindowVisible(h):found.append(h)
  return True
 if parent:u.EnumChildWindows(parent,cb(visit),0)
 else:u.EnumWindows(cb(visit),0)
 return found
def text(h):
 b=c.create_unicode_buffer(5000);send(h,13,len(b),b);return b.value
def wait(fn):
 end=time.monotonic()+6
 while time.monotonic()<end:
  value=fn()
  if value:return value
  time.sleep(.04)
 raise RuntimeError('Timeout: '+str([text(h)[:160] for h in windows(main)] if main else windows()))
def button(label):return wait(lambda:next((h for h in windows(main) if text(h)==label),0))
def click(label):send(button(label),245,0,None)
def setval(h,s):send(h,12,0,c.c_wchar_p(s))
def status(s):return next((text(h) for h in windows(main) if s in text(h)),None)
def field(label):
 h=button(label);return u.GetWindow(h,2)
def attach(process):
 global p,main
 p=process;main=wait(lambda:next((h for h in windows() if 'Hemaframe' in text(h)),0))
 return main
