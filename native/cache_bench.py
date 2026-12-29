from pathlib import Path
import os,subprocess,tempfile,time,sys,statistics
exe=Path(sys.argv[1]).resolve();demo=(exe.parent/'demo.pcap').read_bytes()
with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as t:
 for n in (1024,16384):
  path=Path(t)/f'demo{n}.pcap';path.write_bytes(demo[:24]+demo[24:]*n)
  def timed(*args,program=exe):
   start=time.perf_counter();out=subprocess.check_output([program,*args],timeout=60);return round(1000*(time.perf_counter()-start),2),out
  elapsed,info=timed('--save-index',path);print(info,elapsed,Path(str(path)+'.hfi').stat().st_size)
  filter='tcp.port == 80 && ip.dst == 192.0.2.14'
  runs=[[],[]]
  for i in range(6):
   outputs={}
   for j in [i%2,1-i%2]:
    args=[[path,'--session',filter],['--indexed-summary',path,filter]][j]
    ms,raw=timed(*args);outputs[j]=raw
    if i:runs[j].append(ms)
   if outputs[0]!=outputs[1] or f'shown={3*n} '.encode() not in outputs[1]:raise RuntimeError('wrong rows')
  print(runs, list(map(statistics.median,runs)))
  if len(sys.argv)>2:
   commands=[[path,'--analyze',filter],['--indexed',path,filter],[sys.argv[2],'-n','-r',path,'-Y',filter,'-T','fields','-e','frame.number','-e','frame.cap_len']]
   times=[[],[],[]]
   for i in range(6):
    rows={}
    for j in ((i+k)%3 for k in range(3)):
     ms,raw=timed(*commands[j][1:],program=sys.argv[2]) if j==2 else timed(*commands[j]);fields=[r.split(b'\t') for r in raw.splitlines()]
     rows[j]=[(int(r[0]),int(r[1 if j==2 else 2])) for r in fields]
     if i:times[j].append(ms)
    if rows[0]!=rows[1] or rows[1]!=rows[2] or len(rows[0])!=3*n:raise RuntimeError('different matches')
   print('scan/index/TShark',times,list(map(statistics.median,times)))