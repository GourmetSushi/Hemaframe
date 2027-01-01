from pathlib import Path
import subprocess,sys,tempfile,os,struct
if not __debug__:raise RuntimeError('Assertions required')
exe=Path(sys.argv[1]).resolve();demo=exe.parent/'demo.pcap'
def call(*args,code=0):
 r=subprocess.run([exe,*args],capture_output=True,timeout=15)
 assert r.returncode==code,(r.returncode,r.stdout[:200],r.stderr[:200]);return r.stdout.decode().strip()
with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as tmp:
 ref=Path(tmp)/'before.pcap';data=demo.read_bytes();ref.write_bytes(data[:198]);
 assert call(demo,'--compare',ref)=='new_flows=1 frames=6 first=3'
 assert call(demo,'--compare',demo)=='new_flows=0 frames=0 first=0'
 ref.write_bytes(data[:120]);call(demo,'--compare',ref,code=2)
 for expr,n in [('!(tcp || udp)',0),('udp.port != 53',0),('tcp && (frame.number >= 7 || http)',3),('ip.dst == 192.0.2.14',4),('http || tcp && frame.number < 5',4)]:
  assert len(call(demo,'--analyze',expr).splitlines())==n,expr
 for expr in ['(','udp.port == 65536','frame.number >= -1','tcp ||','!'*64+'tcp','tcp && (dns']:
  call(demo,'--analyze',expr,code=3)
 print('PASS native comparison, evidence, invalid baselines and bounded typed filters')
# Independent wire checks for the synthetic teaching case. Not a general decoder.
def transport(p):
 assert p[12:14]==b'\x08\x00' and p[14]>>4==4
 ihl=(p[14]&15)*4
 assert ihl>=20 and 14+ihl+8<=len(p)
 return 14+ihl

def endpoints(p):
 k=transport(p)
 return ((p[26:30],p[k:k+2]),(p[30:34],p[k+2:k+4]))

def payload(p):
 k=transport(p);size=(p[k+12]>>4)*4
 assert p[23]==6 and size>=20 and k+size<=len(p)
 return p[k+size:]

buf=demo.read_bytes();frames=[];start=24
while start<len(buf):
 n=struct.unpack_from('<I',buf,start+8)[0];start+=16
 assert n and start+n<=len(buf)
 frames.append(buf[start:start+n]);start+=n
assert len(frames)==8
q,r=frames[:2];get,reply=frames[5:7]
assert q[23]==r[23]==17 and endpoints(q)==endpoints(r)[::-1]
query=q[transport(q)+8:];answer=r[transport(r)+8:]
assert query[:2]==answer[:2] and not query[2]&128 and answer[2]&128
assert struct.unpack('!4H',answer[4:12])==(1,0,0,0) and answer[3]&15==0
assert query[12:]==answer[12:]==bytes.fromhex('036c6162076578616d706c650000010001')
assert transport(get)+2==36 and get[36:38]==b'\0P'
assert payload(get).startswith(b'GET /index HTTP/1.1\r\nHost: lab.example\r\n')
assert endpoints(get)==endpoints(reply)[::-1] and payload(reply).startswith(b'HTTP/1.1 200 OK\r\n')
assert all(endpoints(p) in (endpoints(get),endpoints(reply)) for p in frames[2:])
assert frames[7][transport(frames[7])+13]&1
opt=get[:14]+b'F'+get[15:34]+bytes(4)+get[34:]
assert transport(opt)+2==40 and payload(opt)==payload(get)
print('PASS synthetic teaching case: DNS zero answers, HTTP request, reverse 200, FIN and variable IPv4 offset')
