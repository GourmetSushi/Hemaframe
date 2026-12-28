"""Compare frame enumeration, NOT equivalent dissection. Synthetic Ethernet only."""
from pathlib import Path
import os,struct,subprocess,sys,tempfile,time,statistics,json
if not __debug__:raise RuntimeError('Run without -O')
idx,ts=map(Path,sys.argv[1:3]);count=131072
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'bench.pcap'; out=p.with_suffix('.txt')
 frame=bytes.fromhex('02000000000102000000000288b5')+bytes(1010)
 with p.open('wb') as f:
  f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
  for i in range(count):f.write(struct.pack('<IIII',1700000000,i,len(frame),len(frame))+frame)
 times={'index':[],'tshark':[]}
 for n in range(6):
  for key in (['index','tshark'] if n%2==0 else ['tshark','index']):
   cmd=[idx,p] if key=='index' else [ts,'-n','-r',p,'-T','fields','-e','frame.number','-e','frame.cap_len']
   with out.open('wb') as stream:
    t=time.perf_counter();subprocess.run(cmd,stdout=stream,timeout=60,check=True);elapsed=time.perf_counter()-t
   with out.open('rb') as f:
    rows=0
    for rows,line in enumerate(f,1):
     row=list(map(int,line.split()));assert row==([rows,40+(rows-1)*1040,1024] if key=='index' else [rows,1024])
    assert rows==count
   if n:times[key].append(round(elapsed,5))
 print(json.dumps(dict(bytes=p.stat().st_size,frames=count,seconds=times,median={k:statistics.median(v) for k,v in times.items()},engine=subprocess.check_output([ts,'-v']).splitlines()[0].decode())))
