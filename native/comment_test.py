"""Generated PCAPNG only. Check bytes, not just the annotation text."""
import os,struct,subprocess,sys,tempfile
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
cli=Path(sys.argv[1]).resolve();frame=(cli.parent/'demo.pcap').read_bytes()[40:111]
def invoke(*args,data=b'',fail=False):
 r=subprocess.run([cli,*args],input=data,capture_output=True,timeout=10)
 assert r.returncode in ((2,3,4) if fail else (0,)),(args,r.returncode,r.stdout,r.stderr)
 return r.stdout.splitlines()
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as temp:
 p=Path(temp)/'lab input.pcapng';out=Path(temp)/'result.pcapng'
 for endian in ['<','>']:
  def pack(fmt,*a):return struct.pack(endian+fmt,*a)
  def block(k,b):return pack('II',k,len(b)+12)+b+pack('I',len(b)+12)
  def opt(k,v):return pack('HH',k,len(v))+v+bytes(-len(v)%4)
  head=block(0x0a0d0d0a,pack('IHHq',0x1a2b3c4d,1,0,-1))+block(1,pack('HHI',1,0,65535)+opt(9,b'\x06')+bytes(4))
  def epb(opts=b''):return block(6,pack('IIIII',0,0,1234567,len(frame),len(frame))+frame+b'\0'+opts)
  first=opt(1,b'first note')+opt(2,pack('I',1));end=bytes(4)
  original=head+epb()+epb(first+end);p.write_bytes(original)
  assert invoke(p,'--comments','2')==[b'first note']
  assert not invoke(p,'--comments','1')
  import json
  calls=[{'id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'test','version':'1'}}},{'method':'notifications/initialized'}, {'id':2,'method':'tools/call','params':{'name':'frame_evidence','arguments':{'number':2}}}]
  answers=invoke('--mcp',p,data=b''.join(json.dumps(dict(x,jsonrpc='2.0')).encode()+b'\n' for x in calls))
  assert b'first note' not in b''.join(answers) and b'fileOffset' in answers[-1],answers
  for mode in ['--analyze','--inspect']:
   assert b'first note' not in b''.join(invoke(p,mode,''))
  for n in (1,2):
   invoke(p,'--add-comment',str(n),out,data=b'second note\r\n')
   added=opt(1,b'second note')+end
   expected=head+(epb(added)+epb(first+end) if n==1 else epb()+epb(first+added))
   assert p.read_bytes()==original and out.read_bytes()==expected
   assert invoke(out,'--comments',str(n))==([b'first note'] if n==2 else [])+[b'second note']
   if len(sys.argv)>2 and not sys.argv[2].startswith('--'):
    lines=subprocess.check_output([sys.argv[2],'-nr',out,'-T','fields','-e','frame.time_epoch','-e','frame.comment'],timeout=10).splitlines()
    assert len(lines)==2 and lines[n-1].endswith(b'second note') and all(x.startswith(b'1.234567') for x in lines),lines
   invoke(p,'--add-comment','2',out,data=b'no overwrite',fail=True);assert out.read_bytes()==expected
   if '--desktop' in sys.argv and n==2 and endian=='<':
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from ui_probe import attach,text,wait,u
    gui=subprocess.Popen([cli.parent/'Hemaframe.exe','--open',out],cwd=temp);hwnd=None
    try:
     hwnd=attach(gui);wait(lambda:'2 shown' in text(hwnd))
     for key in (40,45):assert u.PostMessageW(hwnd,256,key,0)
     wait(lambda:'Frame 2    Comment 1 of 2' in text(hwnd));assert 'first note' not in text(hwnd)
     assert u.PostMessageW(hwnd,256,39,0);wait(lambda:'Frame 2    Comment 2 of 2' in text(hwnd));assert 'second note' not in text(hwnd)
     assert u.PostMessageW(hwnd,256,27,0);wait(lambda:'Back to packets' in text(hwnd))
     import ctypes as c
     from ctypes import wintypes as wt
     rect=wt.RECT();assert u.GetClientRect(hwnd,c.byref(rect))
     def tap(x):assert u.PostMessageW(hwnd,513,1,x+((rect.bottom-32)<<16))
     assert u.PostMessageW(hwnd,256,45,0);wait(lambda:'Comment 1 of 2' in text(hwnd))
     tap(350);wait(lambda:'Comment 2 of 2' in text(hwnd))
     tap(225);wait(lambda:'Comment 1 of 2' in text(hwnd))
     tap(62);wait(lambda:'Back to packets' in text(hwnd))
     print('PASS mouse and keyboard comment navigation, title privacy and close')
    finally:
     if hwnd:u.PostMessageW(hwnd,16,0,0)
     try:assert gui.wait(timeout=5)==0
     except subprocess.TimeoutExpired:gui.kill();gui.wait();raise
   out.unlink()
  for name in ['NUL.pcapng','nUl.extra.pcapng','NUL .pcapng']:
   invoke(p,'--add-comment','1',Path(temp)/name,data=b'lab',fail=True)
  regular=Path(temp)/'NUL-safe.pcapng';invoke(p,'--add-comment','1',regular,data=b'lab')
  assert invoke(regular,'--comments','1')==[b'lab'];regular.unlink()
  for data in [b'',b'x'*257,b'line\nbreak',b'bad\x00note']:
   invoke(p,'--add-comment','1',out,data=data,fail=True);assert not out.exists()
  for malformed in [pack('HH',1,20),pack('HH',0,1),end+end,opt(1,b'x'*257),opt(1,b'a')*9]:
   p.write_bytes(head+epb(malformed));invoke(p,'--comments','1',fail=True)
   invoke(p,'--add-comment','1',out,data=b'bad',fail=True);assert not out.exists()
  p.write_bytes(head+epb(opt(1,b'\x1b[31m\n\xff')+end));assert invoke(p,'--comments','1')==[br'\x1b[31m\x0a\xff']
  p.write_bytes(head+epb(opt(1,b'z'*256)*8));assert len(invoke(p,'--comments','1'))==8
  invoke(p,'--add-comment','1',out,data=b'x',fail=True);assert not out.exists()
  p.write_bytes(head+epb(opt(1,b'implicit')));invoke(p,'--add-comment','1',out,data=b'a'*256)
  assert out.read_bytes()==head+epb(opt(1,b'implicit')+opt(1,b'a'*256)+end);out.unlink()
  for bad in [original[:-1],original+block(10,bytes(8)),original+original]:
   p.write_bytes(bad);invoke(p,'--add-comment','1',out,data=b'bad',fail=True);assert not out.exists()
  p.write_bytes(original);invoke(p,'--add-comment','1',p,data=b'bad',fail=True);assert p.read_bytes()==original
 print('PASS comment round trip, both byte orders, privacy, clock, malformed and no overwrite')