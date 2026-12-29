"""Synthetic TCP reassembly: compare bytes, not a printable rendering."""
from pathlib import Path
import os,re,struct,subprocess,sys,tempfile
if not __debug__:raise SystemExit('Run with assertions')
exe=Path(sys.argv[1]).resolve();data=(exe.parent/'demo.pcap').read_bytes()
frames=[];pos=24
while pos<len(data):
 n=struct.unpack_from('<I',data,pos+8)[0];frames.append(data[pos:pos+16+n]);pos+=16+n
req,resp=[f[70:] for f in frames[5:7]]
def seg(start,body,base=None,flags=24):
 pkt=bytearray(frames[5][16:70]+body);pkt[47]=flags
 seq=struct.unpack_from('!I',pkt,38)[0] if base is None else base
 struct.pack_into('!I',pkt,38,(seq+start)%2**32);struct.pack_into('!H',pkt,16,len(pkt)-14)
 return frames[5][:8]+struct.pack('<II',len(pkt),len(pkt))+pkt
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
 path=Path(tmp)/'tcp.pcap'
 def trace(rows):path.write_bytes(data[:24]+b''.join(rows))
 def call(mode='--follow-map',stream='0',code=0):
  r=subprocess.run([exe,path,mode,stream],capture_output=True,timeout=12)
  assert r.returncode==code,(r.returncode,r.stdout[:100]);return r.stdout.decode()
 def chunks():
  rows=[row.split('\t') for row in call().splitlines()]
  return [b''.join(bytes.fromhex(r[4]) for r in rows if r[0]==str(side) and r[1]=='data') for side in (0,1)]
 a,b,c=seg(0,req[:7]),seg(7,req[7:19]),seg(19,req[19:])
 for parts in [[a,b,c],[a,c,b,b],[a,seg(4,req[4:19]),c]]:
  trace(frames[:5]+parts+frames[6:]);assert chunks()==[req,resp]
  if len(sys.argv)>2:
   output=subprocess.check_output([sys.argv[2],'-n','-r',path,'-q','-z','follow,tcp,raw,0'],timeout=12)
   assert [b''.join(bytes.fromhex(l.strip().decode()) for l in output.splitlines() if re.fullmatch(rb'\t?[0-9a-fA-F]+',l) and l.startswith(b'\t')==side) for side in (False,True)]==[req,resp]
 trace([seg(4,b'efgh',0xfffffffc),seg(0,b'abcd',0xfffffffc)]);assert chunks()==[b'abcdefgh',b'']
 trace([seg(3,b'XYZ'),seg(0,b'abcdef'),seg(0,b'abcXYZ')]);assert chunks()[0]==b'abcXYZ'
 assert '3 conflicting bytes' in call('--follow') and '0\tdata\t3\t1\t58595a' in call()
 trace([seg(0,b'A\x00B'),seg(8,b'C')]);assert '0\tgap\t3\t2\t5' in call() and chunks()[0]==b'A\x00BC'
 trace([seg(0,b'a'),seg(16777216,b'z')]);call(code=4)
 trace([a]);call(stream='bad',code=3);call(stream='9',code=3)
 trace([a[:-1]]);call(code=2)
 # Repeated SYN before data stays in one stream. Same ISN after RST starts another.
 trace([frames[2],frames[2],a,seg(7,b'',flags=20),frames[2],seg(0,b'NEW')])
 assert chunks()[0]==req[:7] and '4e4557' in call(stream='1')
 print('PASS TCP byte maps, gaps, overlap conflicts, wrap, reorder, retransmit, limits and truncation')