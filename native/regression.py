from pathlib import Path
import subprocess as sp,sys,tempfile,os,struct
if not __debug__:raise RuntimeError('Assertions required')
exe=Path(sys.argv[1]).resolve(); demo=exe.parent/'demo.pcap'; data=demo.read_bytes()
errors=[]
def expect(label,ok):
 if not ok:errors.append(label)
def run(*a):return sp.run([exe,*a],capture_output=True,timeout=6)
def packet(payload,port):
 h=bytearray(data[40:82]);struct.pack_into('!H',h,16,28+len(payload));struct.pack_into('!HH',h,36,port,8+len(payload));return h+payload
def rec(d):return struct.pack('<IIII',1,0,len(d),len(d))+d
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
 path=Path(tmp)/'generated.pcap'
 path.write_bytes(data[:24]+rec(b'abc'))
 expect('partial comparison',b'incomplete baseline_excluded=1' in run(demo,'--compare',path).stdout)
 payloads=[packet(bytes([35,0])+bytes(46),123),packet(data[82:111],5353),packet(bytes(48),123),packet(bytes(12),5353),packet(bytes([35])+bytes(46),123)]
 path.write_bytes(data[:24]+b''.join(map(rec,payloads)))
 for name,index in [('ntp',1),('mdns',2)]:
  rows=run(path,'--analyze',name).stdout.splitlines();expect(name,len(rows)==1 and rows[0].split()[0]==str(index).encode())
 group='('+' && '.join(['ip']*13)+')';expect('term limit',run(demo,'--analyze',' || '.join([group]*5)).returncode==3)
 for endian in ('<','>'):
  def pack(fmt,*args):return struct.pack(endian+fmt,*args)
  def block(kind,body):return pack('II',kind,len(body)+12)+body+pack('I',len(body)+12)
  def interface(res,offset):return block(1,pack('HHI',1,0,65535)+pack('HHB3xHHqI',9,1,res,14,8,offset,0))
  def frame(i,stamp):return block(6,pack('IIIII',i,stamp>>32,stamp&0xffffffff,71,71)+data[40:111]+b'\0')
  shb=block(0x0a0d0d0a,pack('IHHq',0x1a2b3c4d,1,0,-1))
  path.write_bytes(shb+interface(9,-1)+interface(138,3)+frame(0,5000123456)+frame(1,1536)+shb+block(1,pack('HHI',1,0,65535))+frame(0,2345678))
  rows=run(path,'--inspect','').stdout.splitlines();expect('timestamp '+endian,[r.split(b'\t')[15] for r in rows]==[b'4000123',b'4500000',b'2345678'])
print('Failed:',errors);assert not errors
