"""Explicit persistent index, generated fixture only."""
from pathlib import Path
import os, subprocess, sys, tempfile, hashlib, struct
if not __debug__: raise RuntimeError('Assertions required')
cli=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
 src=Path(tmp)/'sample capture.pcap';cache=Path(str(src)+'.hfi')
 demo=(cli.parent/'demo.pcap').read_bytes();src.write_bytes(demo)
 def invoke(*args,ok=True):
  r=subprocess.run([cli,*args],cwd=tmp,timeout=10,capture_output=True)
  assert r.returncode in ((0,) if ok else (2,3)),(args,r.returncode,r.stdout[:100],r.stderr[:100])
  return r.stdout.decode().splitlines()
 def build():return invoke('--save-index',src)
 def query(q,ok=True):return invoke('--indexed',src,q,ok=ok)
 assert build()==['Indexed 8 frames']
 blob=cache.read_bytes();assert b'192.0.2.14' not in blob and b'HTTP' not in blob
 invoke('--save-index',src,ok=False);assert cache.read_bytes()==blob
 for q in ['', 'dns.id == 258 && dns.qry.type == 1', 'dns.flags.response == 1', 'http','udp.port == 53','tcp.stream == 0','frame.number >= 4 && !http']:
  cold=[row.split('\t')[:4] for row in invoke(src,'--analyze',q)]
  assert [row.split('\t') for row in query(q)]==cold
 assert invoke('--indexed-summary',src,'tcp')==invoke(src,'--session','tcp')
 query('(',False)
 for changed in [demo[:-1],demo+b'x',demo[:333]+bytes([demo[333]^1])+demo[334:]]:
  src.write_bytes(changed);assert not query('',False)
 src.write_bytes(demo)
 for broken in [b'',blob[:-1],blob+b'x',blob[:44]+bytes([blob[44]^1])+blob[45:],bytes(len(blob))]:
  cache.write_bytes(broken);assert not query('',False)
 assert hashlib.sha256(blob[32:]).digest()==blob[:32]
 with cache.open('wb') as file:file.truncate(50331649)
 assert not query('',False)
 cache.write_bytes(blob);assert len(query('http'))==2
 src.unlink();src.write_bytes(demo[:111]);assert not query('',False)
 bad=Path(tmp)/'bad.pcap';bad.write_bytes(demo[:90]);invoke('--save-index',bad,ok=False)
 assert not Path(str(bad)+'.hfi').exists()
 for endian in ('<','>'):
  def pack(fmt,*args):return struct.pack(endian+fmt,*args)
  def block(kind,body):return pack('II',kind,len(body)+12)+body+pack('I',len(body)+12)
  trace=Path(tmp)/('little.pcapng' if endian=='<' else 'big.pcapng')
  trace.write_bytes(block(0x0a0d0d0a,pack('IHHq',0x1a2b3c4d,1,0,-1))+block(1,pack('HHI',1,0,65535))+block(6,pack('IIIII',0,0,0,71,71)+demo[40:111]+b'\0'))
  invoke('--save-index',trace)
  assert invoke('--indexed',trace,'dns')==['1\t76\t71\tDNS']
 counts=Path(tmp)/'counts.pcap'
 rr=bytes.fromhex('c00c000100010000001e0004c0000201')
 record=bytearray(demo[24:111]+rr*6)
 struct.pack_into('<II',record,8,len(record)-16,len(record)-16)
 struct.pack_into('!H',record,32,len(record)-30);struct.pack_into('!H',record,54,len(record)-50)
 struct.pack_into('!HHHHH',record,60,0x8180,1,1,2,3)
 counts.write_bytes(demo[:24]+record);invoke('--save-index',counts)
 expr='dns.count.answers == 1 && dns.count.auth_rr == 2 && dns.count.add_rr == 3'
 assert invoke('--indexed',counts,expr)==[f'1\t40\t{len(record)-16}\tDNS']
 # Repeated metadata should not cost more disk than the entire trace.
 big=Path(tmp)/'repeat.pcap';big.write_bytes(demo[:24]+demo[24:]*1024)
 invoke('--save-index',big)
 assert Path(str(big)+'.hfi').stat().st_size<big.stat().st_size
 assert invoke('--indexed-summary',big,'http')==invoke(big,'--session','http')
 oversized=Path(tmp)/'sparse.pcapng'
 with oversized.open('wb') as file:
  file.write(trace.read_bytes());n=268435456
  file.write(pack('II',0x12345678,n));file.seek(n-12,1);file.write(pack('I',n))
 invoke('--indexed',oversized,'tcp',ok=False)
 invoke('--save-index',oversized,ok=False)
 assert not Path(str(oversized)+'.hfi').exists()
 print('PASS protected PCAP and PCAPNG indexes, cold/warm fields, no overwrite, changed content, damaged index')