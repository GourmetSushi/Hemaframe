"""One generated TCP direction, same expected bytes. Compare fresh CLI processes."""
from pathlib import Path
import os,sys,subprocess,tempfile,struct,re,time,statistics
exe,ts=map(lambda v:Path(v).resolve(),sys.argv[1:3]);demo=(exe.parent/'demo.pcap').read_bytes()
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
 path=Path(tmp)/'stream.pcap'
 for count in (128,4096):
  payload=bytes(range(256))*4;expected=payload*count
  with path.open('wb') as out:
   out.write(demo[:24]);out.write(demo[198:408])
   for i in range(count):
    packet=bytearray(demo[424:478]+payload)
    struct.pack_into('!H',packet,16,len(packet)-14)
    struct.pack_into('!I',packet,38,(struct.unpack_from('!I',packet,38)[0]+i*len(payload))%2**32)
    out.write(struct.pack('<IIII',1700000000+i//1000,i%1000*1000,len(packet),len(packet))+packet)
  runs=[[],[]]
  for trial in range(6):
   for j in (trial%2,1-trial%2):
    cmd=[exe,path,'--follow-map','0'] if not j else [ts,'-n','-r',path,'-q','-z','follow,tcp,raw,0']
    start=time.perf_counter();out=subprocess.check_output(cmd,timeout=60).splitlines();elapsed=round(1000*(time.perf_counter()-start),3)
    parts=[r.split(b'\t')[4] for r in out] if not j else [r for r in out if re.fullmatch(rb'[0-9a-fA-F]+',r)]
    if b''.join(bytes.fromhex(x.decode()) for x in parts)!=expected:raise RuntimeError((j,count,len(parts)))
    if trial:runs[j].append(elapsed)
  print(count,len(expected),runs,list(map(statistics.median,runs)))
