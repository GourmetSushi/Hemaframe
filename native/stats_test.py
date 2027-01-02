"""Generated demo only. Compare with TShark when supplied."""
from pathlib import Path
import subprocess,sys,tempfile,os,re
if not __debug__:raise SystemExit('assertions required')
exe=Path(sys.argv[1]).resolve();demo=exe.parent/'demo.pcap'
def stats(mode,query='',path=demo):
 return subprocess.check_output([exe,'--stats',path,mode,query],text=True,timeout=8).splitlines()
assert stats('flows','tcp')==['TCP/192.0.2.14#49155/198.51.100.27#80\t6\t406\t3']
assert '192.0.2.14\t8\t548\t1' in stats('hosts')
assert 'IPv4/TCP\t6\t406\t3' in stats('layers')
assert stats('seconds')==['+0s\t8\t548\t1']
assert stats('hosts','tcp && udp')==[]
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 p=Path(d)/'cut.pcap';p.write_bytes(demo.read_bytes()[:-1])
 for path,mode,q in [(p,'flows',''),(demo,'seconds','tcp ne='),(demo,'bad','')]:
  r=subprocess.run([exe,'--stats',path,mode,q],capture_output=True,timeout=6);assert r.returncode in (2,3) and not r.stdout,r
 # One distinct second per packet. Exceed the table bound, then filter below it.
 import struct
 blob=demo.read_bytes();record=blob[24:111];big=Path(d)/'many.pcap'
 big.write_bytes(blob[:24]+b''.join(struct.pack('<I',s)+record[4:] for s in range(32769)))
 r=subprocess.run([exe,'--stats',big,'seconds',''],capture_output=True,timeout=12)
 assert r.returncode==2 and not r.stdout
 assert stats('seconds','frame.number == 32769',big)==['+32768s\t1\t71\t32769']
 assert len(stats('seconds','frame.number <= 32768',big))==32768
 # Keep capture origin even when filtered out. A later row in the same
 # bin has an earlier timestamp, but the jump must use capture order.
 offsets=[0,999999,1000000,1000001,500000,3000000]
 p.write_bytes(blob[:24]+b''.join(struct.pack('<II',*divmod(t,1000000))+record[8:] for t in offsets))
 assert stats('seconds','frame.number > 1',p)==[
  '+0s\t2\t142\t2','+1s\t2\t142\t3','+3s\t1\t71\t6']
 same=bytearray(record);same[46:50]=same[42:46];same[39]=1
 p.write_bytes(blob[:24]+same)
 assert stats('hosts','',p)==['192.0.2.14\t2\t142\t1']
 assert 'IPv4/ICMP\t1\t71\t1' in stats('layers','',p)
 def block(kind,data):
  size=len(data)+12
  return struct.pack('<II',kind,size)+data+struct.pack('<I',size)
 sh=block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1))
 interface=block(1,struct.pack('<HHI',1,0,65535))
 def ep(sec):return block(6,struct.pack('<IIIII',0,sec>>32,sec&0xffffffff,71,71)+record[16:]+b'\0')
 p.write_bytes(sh+interface+ep(2**64-1)+ep(0))
 assert stats('seconds','',p)==['+0s\t1\t71\t1','[before or missing origin]\t1\t71\t2']
 negative=block(1,struct.pack('<HHIHHq',1,0,65535,14,8,-1))
 p.write_bytes(sh+negative+ep(0)+ep(1000005))
 assert stats('seconds','',p)==['[no timestamp]\t1\t71\t1','[before or missing origin]\t1\t71\t2']
if len(sys.argv)>2:
 out=subprocess.check_output([sys.argv[2],'-nr',demo,'-q','-z','conv,tcp','-z','endpoints,ip','-z','io,phs','-z','io,stat,1'],text=True,timeout=10)
 for pattern in [r'49155.*<->.*80.*6 +406 bytes',r'192\.0\.2\.14 +8 +548',r'tcp +frames:6 +bytes:406',r'\| +8 +\| +548 +\|']:assert re.search(pattern,out),out
print('PASS filtered statistics, frame attribution and malformed inputs')