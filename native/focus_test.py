"""Test native stream focus on a private, non-input Win32 desktop. Never switch desktops."""
import ctypes as c, subprocess, sys, time, uuid, tempfile, struct, os
from ctypes import wintypes as wt
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from desktop_gate import require_desktop
require_desktop()
if not __debug__:raise RuntimeError('Assertions required')
u=c.WinDLL('user32',use_last_error=True)
if len(sys.argv)!=2 and sys.argv[2:] not in (['--interleaved'],['--bench']):raise ValueError('Pass the path to Hemaframe.exe')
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
from ui_probe import attach,text,wait
u.SetProcessDPIAware();g=c.WinDLL('gdi32');exe=Path(sys.argv[1]).resolve()
# Derive two interleaved four-frame streams from the packaged synthetic demo only.
bench='--bench' in sys.argv
extra='--interleaved' in sys.argv or bench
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
 if bench:
  total=int(os.getenv('HF_ROWS','131072'));assert 1000<=total<=250000
  # SYN, many identical ACKs belonging to another stream, SYN/ACK.
  out=out[:94]+out[374:444]*(total-2)+out[164:234]
 fixture.write_bytes(out);args+=['--open',str(fixture)]
 if os.getenv('HF_TSHARK') and not bench:
  streams=subprocess.check_output([os.environ['HF_TSHARK'],'-n','-r',fixture,'-T','fields','-e','tcp.stream'],timeout=10).splitlines()
  assert streams==[b'0',b'1']*4,streams
  print('PASS TShark interleaved stream oracle',streams)
si=Startup(cb=c.sizeof(Startup),desktop=name);p=Process();h=None
assert si.desktop==name and si.cb==104
if not k.CreateProcessW(str(exe),c.create_unicode_buffer(subprocess.list2cmdline(args)),None,None,False,0x08004000,None,str(exe.parent),c.byref(si),c.byref(p)):raise c.WinError(c.get_last_error())
try:
 h=attach(p);wait(lambda:(f'{total} shown' if bench else '8 shown') in text(h));time.sleep(.3)
 assert u.SetWindowPos(h,None,0,0,1024,768,0x14);time.sleep(.2)
 r=wt.RECT();assert u.GetClientRect(h,c.byref(r));w=r.right
 assert u.GetDpiForWindow(h)==96 and w>=900
 def send(m,k=0,v=0):assert u.PostMessageW(h,m,k,v)
 def mouse(x,y,m=513):send(m,int(m==513),(x&65535)+((y&65535)<<16))
 def pixel(x,y,move=None):
  dc=u.GetDC(h);assert dc
  mem=g.CreateCompatibleDC(dc);bmp=g.CreateCompatibleBitmap(dc,w,r.bottom);old=g.SelectObject(mem,bmp)
  try:
   if move:mouse(*move,512);time.sleep(.012)
   assert u.PrintWindow(h,mem,3)
   return g.GetPixel(mem,x,y)
  finally:g.SelectObject(mem,old);g.DeleteObject(bmp);g.DeleteDC(mem);u.ReleaseDC(h,dc)
 def snapshot(name="workspace.png",hover=False,frame=False):
  # Only the private desktop's synthetic demo client, never the input screen.
  import zlib
  width,height=w,r.bottom
  if frame:
   outer=wt.RECT();assert u.GetWindowRect(h,c.byref(outer))
   width,height=outer.right-outer.left,outer.bottom-outer.top
  dc=u.GetDC(h);mem=g.CreateCompatibleDC(dc);bmp=g.CreateCompatibleBitmap(dc,width,height)
  old=g.SelectObject(mem,bmp)
  try:
   if hover:
    for attempt in range(8):
     mouse(400,25,512);time.sleep(.012);assert u.PrintWindow(h,mem,3)
     if g.GetPixel(mem,331,12)==0x564632:break
    else:raise AssertionError('Compare hover missing from rendered bitmap')
   else:assert u.PrintWindow(h,mem,2 if frame else 3)
   g.SelectObject(mem,old)
   info=struct.pack('<IiiHH6I',40,width,-height,1,32,0,0,0,0,0,0)
   pixels=c.create_string_buffer(width*height*4)
   assert g.GetDIBits(mem,bmp,0,height,pixels,info,0)==height
   raw=pixels.raw;rows=bytearray()
   for i in range(height):
    line=raw[i*width*4:(i+1)*width*4];rgb=bytearray(width*3)
    rgb[::3],rgb[1::3],rgb[2::3]=line[2::4],line[1::4],line[::4]
    rows.append(0);rows.extend(rgb)
   def chunk(tag,data):return struct.pack('>I',len(data))+tag+data+struct.pack('>I',zlib.crc32(tag+data))
   png=bytes.fromhex('89504e470d0a1a0a')+chunk(b'IHDR',struct.pack('>IIBBBBB',width,height,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(rows))+chunk(b'IEND',b'')
   with open(Path(os.environ['HF_DEMO_PNG']).with_name(name),'xb') as dest:dest.write(png)
  finally:g.SelectObject(mem,old);g.DeleteObject(bmp);g.DeleteDC(mem);u.ReleaseDC(h,dc)
 def row(i):return 150+(i-1)*28
 def select(i):mouse(96,row(i)+10);time.sleep(.2)
 def peer(i):return pixel(7,row(i)+8)==0xc6d66b
 def check(ids):
  time.sleep(.25);actual=[i for i in range(1,9) if peer(i)]
  if actual!=ids:
   print('colors',[(i,hex(pixel(7,row(i)+8))) for i in range(1,9)])
  assert actual==ids,(actual,ids,text(h));assert '8 shown' in text(h)
 if bench:
  import statistics,json
  def timed(key,expected):
   start=time.perf_counter();send(256,key)
   while not text(h).endswith(expected):
    if time.perf_counter()-start>4:raise AssertionError((expected,text(h)))
    time.sleep(.001)
   return round(1000*(time.perf_counter()-start),3)
  def measure(m,key,expected):
   t=time.perf_counter();send(m,key)
   while expected not in text(h):
    if time.perf_counter()-t>5:raise AssertionError((expected,text(h)))
    time.sleep(.001)
   return round(1000*(time.perf_counter()-t),3)
  select(1);pin_ms=measure(258,16,'Pinned TCP #0')
  def sample():return [timed(35 if j%2==0 else 36,'Frame '+str(total if j%2==0 else 1)) for j in range(14)]
  samples=sample()
  for ch in 'frame.number != 2':send(258,ord(ch))
  time.sleep(.25);filter_ms=measure(258,13,f'{total-1} shown');select(1);filtered=sample()
  print(json.dumps({'rows':total,'pin_ms':pin_ms,'filter_ms':filter_ms,'all_ms':samples,'filtered_ms':filtered,'medians':[statistics.median(a[2:]) for a in (samples,filtered)]}));sys.exit(0)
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
  apply('frame.number == 2',1);send(258,7);wait(lambda:'No later visible' in text(h))
  apply('frame.number == 5',1);send(258,7);wait(lambda:'Resumed at frame 5' in text(h))
  apply('frame.number <= 4',4);send(256,35);selected(3);assert '2/2' in text(h) and text(h).endswith('Frame 3'),text(h)
  apply('frame.number >= 2 && frame.number <= 5',4);send(256,35);selected(2);assert '1/2' in text(h) and text(h).endswith('Frame 3'),text(h)
  apply('frame.number == 2 || frame.number == 5',2);send(256,35);selected(2);assert '1/1' in text(h) and text(h).endswith('Frame 5')
  send(256,35);wait(lambda:'No visible' in text(h));selected(2)
  apply('tcp.stream == 1',4);send(256,35);wait(lambda:'No visible' in text(h));assert not any(peer(i) for i in range(1,5))
  apply('udp',0);send(256,35);wait(lambda:'No visible' in text(h))
  send(258,27);time.sleep(.3);select(4);check([1,3,5,7]);mouse(w-111,r.bottom-266);selected(3)
  pin();select(2);check([4,6,8]);send(258,16);select(1);check([2,4,6,8]);send(256,123);check([])
  send(256,123);check([3,5,7]);pin();mouse(w-380,22);time.sleep(.35);select(1);check([])
  pin();wait(lambda:'Select a TCP packet' in text(h));select(3);check([4,5,6,7,8])
  print('PASS two interleaved streams, reverse path, wrap, excluded/empty views, unpin, file reset');sys.exit(0)
 # The same full rectangle must paint and accept input, including at its edges.
 def over(x,y,px,py,color):
  # On a non-input desktop TME_LEAVE immediately queues a leave. Sample the
  # painted frame inside the exit grace period, then check idle separately.
  colors=set()
  for attempt in range(8):
   actual=pixel(px,py,(x,y));colors.add(hex(actual))
   if actual==color:return
  raise AssertionError((x,y,px,py,hex(color),colors,text(h)))
 for left,right in [(160,240),(244,324),(328,412),(w-477,w-413),(w-409,w-347),(w-343,w-285),(w-281,w-224)]:
  over(left,10,left+1,11,0x564632)
  over(right-1,43,right-2,42,0x564632)
  over(right,43,right-2,42,0x281e18)
 over(400,25,331,12,0x564632)
 if os.getenv('HF_DEMO_PNG'):snapshot('compare-hover.png',True)
 send(675);wait(lambda:pixel(331,12)==0x281e18)
 over(w-200,5,w-218,14,0x461eb8)
 over(w-200,24,w-218,14,0x582bd3)
 for left,right,y in [(w-359,w-211,68),(w-203,w-112,68),(w-112,w-18,68),(185,345,r.bottom-281),(w-230,w-158,r.bottom-281)]:
  over(left,y,left+1,y+2,0x564632)
  over(right-1,y+28,right-2,y+2,0x564632)
 mouse(w-150,85);wait(lambda:'Conversations' in text(h))
 mouse(230,28);wait(lambda:'IP endpoints' in text(h))
 mouse(45,189);wait(lambda:pixel(14,180)==0x362541)
 if os.getenv('HF_DEMO_PNG'):snapshot('statistics.png')
 mouse(w-100,r.bottom-35);wait(lambda:'Evidence frame' in text(h))
 send(256,112);wait(lambda:'Conversations' in text(h));mouse(54,r.bottom-35);wait(lambda:'Back to packets' in text(h))
 print('PASS toolbar edges, gaps, leave, capture bounds and mouse-only evidence navigation')
 select(6);check([3,4,5,7,8])
 # A permanently highlighted destination must not pass. Check both transitions.
 edge_x=355 if w<1150 else w*38//100
 stride=16 if w-edge_x>=692 else 8
 def port_mark(offset):
  return pixel(edge_x+80+offset%stride*27,r.bottom-289+48+offset//stride*24)==0x441fa6
 for field,expected in [(3,[34,35]),(4,[36,37]),(3,[34,35])]:
  mouse(60,r.bottom-289+55+field*30)
  wait(lambda:[o for o in range(33,41) if port_mark(o)]==expected)
 mouse(60,r.bottom-289+55+4*30)
 wait(lambda:port_mark(36) and port_mark(37))
 if os.getenv("HF_DEMO_PNG"):
  snapshot();snapshot('window.png',frame=True)
 # Independent cursor: selection and history are not the investigation path.
 send(258,16);wait(lambda:'Pinned TCP' in text(h));select(2)
 if os.getenv('HF_DEMO_PNG'):snapshot('detour.png')
 mouse(w-276,r.bottom-266);wait(lambda:'Resumed at frame 7' in text(h))
 assert pixel(1,row(7)+8)==0x8d75ff
 if os.getenv('HF_DEMO_PNG'):snapshot('resume.png')
 select(1);send(258,7);wait(lambda:'Resumed at frame 8' in text(h))
 assert pixel(1,row(8)+8)==0x8d75ff
 select(2);send(258,7);wait(lambda:'No later visible' in text(h))
 assert pixel(1,row(2)+8)==0x8d75ff
 send(258,16);wait(lambda:'Focus follows' in text(h));select(6)
 print('PASS Resume 6 via DNS 2 to 7 via DNS 1 to 8, no wrap')
 # Drag both dividers, check physical location and keyboard reset.
 def drag(x,y,x2,y2):
  mouse(x,y);send(512,1,(x2&65535)+((y2&65535)<<16));mouse(x2,y2,514);time.sleep(.25)
 drag(355,r.bottom-140,425,r.bottom-140)
 assert pixel(425,r.bottom-160)==0x443830
 drag(570,r.bottom-289,570,r.bottom-340)
 assert pixel(20,r.bottom-340)==0x443830
 # Seven byte rows must not truncate the independent sixth field target.
 edge=r.bottom-267
 drag(570,r.bottom-340,570,edge)
 mouse(75,edge+60);wait(lambda:pixel(14,edge+54)==0x362541)
 mouse(75,edge+220);wait(lambda:pixel(14,edge+206)==0x362541)
 select(1);drag(570,edge,570,246)
 assert pixel(1,160)==0x8d75ff
 mouse(80,239);time.sleep(.25)
 assert pixel(1,160)==0x8d75ff,'partial row selected a hidden frame'
 mouse(80,230);wait(lambda:pixel(1,215)==0x8d75ff)
 print('PASS sixth field, blank row gutter and last complete packet')
 mouse(w-249,25);wait(lambda:'Workspace layout' in text(h))
 mouse(90,134);wait(lambda:'Balanced' in text(h));time.sleep(.25)
 assert pixel(355,r.bottom-160)==0x443830 and pixel(20,r.bottom-289)==0x443830
 send(258,12);wait(lambda:'Workspace layout' in text(h))
 if os.getenv('HF_DEMO_PNG'):snapshot('layout.png')
 send(256,27);wait(lambda:'Back to packets' in text(h))
 def adjust(horizontal,vertical,x,y):
  send(258,12);wait(lambda:'Workspace layout' in text(h))
  send(256,horizontal);send(256,vertical);send(256,27)
  wait(lambda:'Back to packets' in text(h))
  wait(lambda:pixel(x,r.bottom-160)==0x443830 and pixel(20,y)==0x443830)
 adjust(39,38,371,r.bottom-317)
 adjust(37,40,355,r.bottom-289)
 print('PASS keyboard resize of both panes and inverse moves')
 print('PASS drag panes, balanced reset and keyboard layout access')
 mouse(275,25);wait(lambda:'6 shown' in text(h));mouse(275,25);wait(lambda:'Reassembled 82 bytes' in text(h))
 mouse(360,r.bottom-32);wait(lambda:'frame 7' in text(h))
 if os.getenv('HF_DEMO_PNG'):snapshot('stream.png')
 mouse(w-95,r.bottom-32);wait(lambda:'Evidence frame 7' in text(h))
 mouse(189,28);wait(lambda:'8 shown' in text(h))
 print('PASS mouse-only TCP stream, reverse sender and source frame')
 select(2);check([])
 select(3);check([4,5,6,7,8]);mouse(w-260,80);check([]);send(256,123);check([4,5,6,7,8])
 for ch in 'tcp':send(258,ord(ch))
 send(258,13);wait(lambda:'6 shown' in text(h));time.sleep(.2)
 # Draft text must never silently replace the six-frame TCP view.
 def filter_mark(color):wait(lambda:pixel(19,77)==color)
 filter_mark(0xc6d66b)
 send(258,ord('!'));filter_mark(0xc2aea0)
 send(258,13);filter_mark(0x8d75ff);assert '6 shown' in text(h)
 send(256,40);time.sleep(.15);filter_mark(0x8d75ff)
 if os.getenv('HF_DEMO_PNG'):snapshot('invalid-filter.png')
 send(258,18);filter_mark(0xc6d66b);assert '6 shown' in text(h)
 for _ in range(3):send(258,8)
 for ch in 'udp'+' '*117:send(258,ord(ch))
 filter_mark(0xc2aea0)
 send(258,ord('x'));send(258,13);filter_mark(0x8d75ff)
 wait(lambda:'120 ASCII' in text(h));assert '6 shown' in text(h)
 send(258,18);filter_mark(0xc6d66b)
 send(258,0x100);send(258,13);filter_mark(0x8d75ff)
 assert '6 shown' in text(h)
 send(258,18);filter_mark(0xc6d66b);send(258,13);wait(lambda:'Filter applied' in text(h))
 assert '6 shown' in text(h)
 print('PASS draft, rejected syntax, overlength, non-ASCII and restore active TCP filter')
 assert sum(peer(i) for i in range(1,7))==5
 send(256,123);time.sleep(.25);assert '6 shown' in text(h) and not any(peer(i) for i in range(1,7))
 send(256,123);send(258,27);wait(lambda:'8 shown' in text(h));select(6);send(256,117);time.sleep(.3)
 assert pixel(7,row(4)+8)==0x616700;print('PASS selected TCP context, UDP isolation, F12, mouse, filters and light theme')

 # Inverse moves restore pixels at this size, but keep a proportional split.
 # Start zoom testing from the adaptive Balanced preset, not that custom ratio.
 send(258,12);wait(lambda:'Workspace layout' in text(h))
 send(256,49);wait(lambda:'Balanced' in text(h))
 # Small runners cap windows at desktop size. Use the actual fitted zoom and
 # choose signed words that also reproduce the old unsigned bug below 200%.
 for _ in range(3):send(256,121);time.sleep(.2)
 pct=min(200,w*100//900,r.bottom*100//540);assert pct>103,pct
 lw,lh=w*100//pct,r.bottom*100//pct
 def sx(x):return (x*w+lw-1)//lw
 def sy(y):return (y*r.bottom+lh-1)//lh
 def divider(x,y,vertical):
  return any(pixel(sx(x)+(i if vertical else 0),sy(y)+(0 if vertical else i))==0xe8e1dc for i in range(-2,3))
 assert divider(355,lh-145,True)
 drag(sx(355),sy(lh-145),-32760,sy(lh-145))
 assert divider(350,lh-145,True)
 drag(sx(570),sy(lh-289),sx(570),-32760)
 assert divider(20,234,False)
 print('PASS captured drags past left and top clamp to near edges at fitted zoom',pct)

finally:
 if h:u.PostMessageW(h,16,0,0)
 handle=c.c_void_p(p.process);done=k.WaitForSingleObject(handle,3000)==0
 if not done:k.TerminateProcess(handle,1);k.WaitForSingleObject(handle,2000)
 k.CloseHandle(c.c_void_p(p.thread));k.CloseHandle(handle)
 u.SetThreadDesktop(original);u.CloseDesktop(desktop)
 if extra:temp.cleanup()
 assert done