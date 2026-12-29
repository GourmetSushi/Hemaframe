"""Frozen synthetic demo answers; optional comparison with installed TShark."""
from pathlib import Path
import json,subprocess,sys
exe=Path(sys.argv[1]).resolve();src=exe.parent/'demo.pcap'
cases=json.loads(Path(__file__).with_name('filter_cases.json').read_text())
errors=[]
for expr,expected in cases.items():
 commands=[[exe,src,'--analyze',expr]]
 if len(sys.argv)>2: commands.append([sys.argv[2],'-n','-r',src,'-Y',expr,'-T','fields','-e','frame.number'])
 for j,args in enumerate(commands):
  r=subprocess.run(args,capture_output=True,timeout=10)
  ids=[int(row.split()[0]) for row in r.stdout.splitlines()] if not r.returncode else None
  if ids!=expected or (r.returncode and r.returncode not in ([2,3,4] if j else [3])):errors.append((j,expr,expected,ids,r.returncode))
if errors:raise SystemExit(str(errors))
print('PASS',len(cases),'filter cases, engines',len(commands))
