import ctypes as c,subprocess,sys,time,struct,os
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from ui_probe import attach,send,text,wait,u
from ui_probe import windows,setval
import tempfile
if not __debug__:raise SystemExit('Run with assertions')
exe=Path(sys.argv[1]).resolve();main=None
with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as tmp:
 ref=Path(tmp)/'dns.pcap';ref.write_bytes((exe.parent/'demo.pcap').read_bytes()[:198])
 p=subprocess.Popen([exe],cwd=tmp)
 def key(n):assert u.PostMessageW(main,256,n,0)
 def choose(path):
  def edit():
   for dlg in windows():
    if dlg==main:continue
    for h in windows(dlg):
     cls=c.create_unicode_buffer(90);u.GetClassNameW(h,cls,90)
     if cls.value=='Edit' and u.GetDlgCtrlID(h)==1148:return dlg,h
  dlg,h=wait(edit);setval(h,str(path));assert text(h)==str(path);u.PostMessageW(dlg,273,1,0)
 try:
  main=attach(p);wait(lambda:'8 shown' in text(main));key(113);wait(lambda:'6 shown' in text(main))
  key(113);wait(lambda:'Reassembled 82 bytes' in text(main));print(text(main))
  key(39);wait(lambda:'frame 7' in text(main));key(13);wait(lambda:'Evidence frame 7' in text(main))
  assert u.PostMessageW(main,258,27,0);wait(lambda:'8 shown' in text(main));key(114);choose(ref)
  wait(lambda:'new_flows=1 frames=6 first=3 shared_flows=1 baseline_only=0 first_baseline=0' in text(main));print(text(main))
  def swap(count,side):
   assert u.PostMessageW(main,258,2,0)
   wait(lambda:f'{count} shown' in text(main) and side in text(main))
  assert u.PostMessageW(main,258,ord('t'),0)
  swap(6,'Clear the draft');assert u.PostMessageW(main,258,18,0)
  wait(lambda:'Draft discarded' in text(main))
  original=ref.read_bytes();ref.write_bytes(original[:-1]+bytes([original[-1]^1]))
  swap(6,'Comparison file changed')
  ref.write_bytes(original);swap(0,'Baseline only');assert 'first_baseline=3' in text(main)
  for msg in (513,514):assert u.PostMessageW(main,msg,int(msg==513),365+(24<<16))
  wait(lambda:'6 shown' in text(main) and 'Original only' in text(main))
  print('PASS changed source rejected, restored, toolbar swap back')
  key(112);wait(lambda:'Conversations    6 displayed    1 group    frame 3' in text(main))
  for name in ('IP endpoints','Protocol layers','Traffic per second'):
   key(39);wait(lambda:name in text(main))
  key(13);wait(lambda:'Evidence frame 3' in text(main));print('PASS statistics on comparison and evidence jump')
  key(115);choose(ref);wait(lambda:'2 shown' in text(main));print(text(main))
  key(114);choose(exe.parent/'demo.pcap')
  wait(lambda:'0 shown' in text(main) and 'shared_flows=1 baseline_only=1 first_baseline=3' in text(main))
  swap(6,'Baseline only');assert 'frames=6 first=3' in text(main)
  swap(0,'Original only')
  assert u.PostMessageW(main,258,27,0);wait(lambda:'2 shown' in text(main))
  print('PASS reverse comparison: zero visible, one baseline-only, Esc restores both')
  key(118);wait(lambda:'Index saved' in text(main))
  side=Path(str(ref)+'.hfi');assert side.is_file()
  key(122);choose(ref);wait(lambda:'Verified index' in text(main));assert '2 shown' in text(main)
  side.write_bytes(b'corrupt');key(122);choose(ref)
  wait(lambda:'Index rejected' in text(main));assert '2 shown' in text(main)
  print('PASS save, indexed open and safe rejection in desktop')
  try:
   with ref.open('r+b'):pass
  except PermissionError:print('PASS active source protected against replacement')
  else:raise AssertionError('Current index permits same-size overwrite')
  many=Path(tmp)/'many.pcap';record=ref.read_bytes()[24:111]
  many.write_bytes(ref.read_bytes()[:24]+b''.join(record[:50]+struct.pack('!H',i)+record[52:] for i in range(1,32770)))
  key(115);choose(many);wait(lambda:'32769 shown' in text(main));key(112);wait(lambda:'32768 groups' in text(main))
  key(13);key(39);wait(lambda:'IP endpoints    32769 displayed    2 groups' in text(main))
  key(37);wait(lambda:'32768 groups' in text(main));key(27);wait(lambda:'Back to packets' in text(main))
  print('PASS oversized conversations do not block endpoint statistics')
 finally:
  if main:u.PostMessageW(main,16,0,0)
  try:assert p.wait(timeout=4)==0
  except subprocess.TimeoutExpired:p.kill();p.wait();raise