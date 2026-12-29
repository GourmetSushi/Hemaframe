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
  click('Demo');wait(lambda:status('8 shown'));assert status('Destination port: 49155')
  display=field('Display');setval(display,'tcp.port == 80 && http');click('Apply');wait(lambda:status('2 shown'))
  assert status('Frame 7 ') and status('48 54 54 50')
  setval(display,'tcp.port ==');click('Apply');wait(lambda:status('Invalid display filter'))
  click('Clear');wait(lambda:status('8 shown'));click('Demo');u.PostMessageW(main,16,0,0)
  assert p.wait(timeout=4)==0
  print('PASS no capture driver, offline packet view, display error recovery, close during reload')
 finally:
  if p.poll() is None:p.kill();p.wait()
