"""Warm CLI process times for one occupied bin on repeated generated packets."""
from pathlib import Path
import subprocess,sys,time,tempfile,os,statistics,re
if not __debug__: raise SystemExit('assertions required')
exe=Path(sys.argv[1]).resolve();blob=(exe.parent/'demo.pcap').read_bytes()
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'repeat.pcap'
 for n in (128,16384):
  p.write_bytes(blob[:24]+blob[24:]*n)
  timings=[[],[]]
  for rep in range(6):
   for i,cmd in enumerate(([exe,'--stats',p,'seconds',''],[sys.argv[2],'-nr',p,'-q','-z','io,stat,1'])):
    start=time.perf_counter();out=subprocess.check_output(cmd,text=True,timeout=60);ms=(time.perf_counter()-start)*1000
    if i:assert re.search(rf'\| +{8*n} +\| +{548*n} +\|',out),out
    else:assert out.strip()==f'+0s\t{8*n}\t{548*n}\t1',out
    if rep:timings[i].append(round(ms,3))
  for i,samples in enumerate(timings):print(8*n,['Blood','TShark'][i],samples,statistics.median(samples))
