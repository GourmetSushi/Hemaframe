"""Exercise a portable desktop without Npcap discovery or PATH dependencies."""
import subprocess, sys, tempfile, os
from pathlib import Path
if not __debug__: raise RuntimeError('Run without -O')
from ui_probe import attach,click,wait,status,button,field,text,setval,u
exe=Path(sys.argv[1]).resolve();main=None
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
 p=subprocess.Popen([exe],cwd=tmp,env=dict(os.environ,HEMAFRAME_NO_CAPTURE='1',HEMAFRAME_WIRESHARK='disabled',PATH=''))
 try:
  main=attach(p)
  wait(lambda:status('Capture disabled'))
  assert not u.IsWindowEnabled(button('Start capture')),'Start enabled without driver'
  click('Demo');wait(lambda:status('8 shown'))
  display=field('Display')
  def apply(expr,count):
   setval(display,expr);click('Apply');wait(lambda:status(str(count)+' shown'))
  # Assert exact frame contents independently of follow mode and current row.
  apply('frame.number == 8',1)
  wait(lambda:status('Frame 8 ') and status('Destination port: 49155'))
  apply('tcp.port == 80 && http',2)
  apply('http && frame.number == 7',1)
  wait(lambda:status('Frame 7 ') and status('48 54 54 50'))
  setval(display,'tcp.port ==');click('Apply');wait(lambda:status('Invalid display filter'))
  click('Clear');wait(lambda:status('8 shown'));click('Demo');u.PostMessageW(main,16,0,0)
  assert p.wait(timeout=4)==0
  print('PASS no capture driver, offline packet view, display error recovery, close during reload')
 finally:
  if p.poll() is None:p.kill();p.wait()
