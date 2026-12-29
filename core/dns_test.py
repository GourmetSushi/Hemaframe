"""Generated UDP DNS records, including a compressed answer and internally truncated bodies."""
from pathlib import Path
import os,struct,sys,subprocess,tempfile
if not __debug__:raise RuntimeError('assertions required')
cli=Path(sys.argv[1]).resolve();base=(cli.parent/'demo.pcap').read_bytes()
fields='frame.number dns.id dns.flags.response dns.flags.rcode dns.flags.truncated dns.flags.opcode dns.qry.type dns.count.queries dns.count.answers dns.count.auth_rr dns.count.add_rr'.split()
def frame(body):
 h=bytearray(base[40:82]);struct.pack_into('!H',h,16,len(body)+28);struct.pack_into('!H',h,38,len(body)+8)
 return struct.pack('<IIII',1,0,len(h)+len(body),len(h)+len(body))+h+body
q=base[82:111];ans=q[:2]+bytes.fromhex('81800001000100000000')+q[12:]+bytes.fromhex('c00c000100010000001e0004c0000201')
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
 p=Path(tmp)/'dns.pcap'
 def rows(expr,diff=True):
  args=['-Y',expr,'-T','fields']+[a for f in fields for a in ('-e',f)]
  actual=subprocess.check_output([cli,p,*args],text=True,timeout=6).splitlines()
  if diff and len(sys.argv)>2:
   other=subprocess.check_output([sys.argv[2],'-nr',p,*args],text=True,timeout=6).splitlines();assert actual==other,(actual,other)
  return actual
 p.write_bytes(base[:24]+frame(q)+frame(ans))
 expected=['1\t0x0102\tFalse\t\tFalse\t0\t1\t1\t0\t0\t0','2\t0x0102\tTrue\t0\tFalse\t0\t1\t1\t1\t0\t0']
 assert rows('dns')==expected
 for query in ['dns.flags.response == 1','dns.flags.rcode == 0','dns.count.answers > 0 && dns.qry.type == 1']:
  assert rows(query)==expected[1:]
 assert rows('dns.id == 258')==expected
 bad=[ans[:n] for n in range(len(ans))]+[ans[:29]+v+ans[31:] for v in [b'\xc0\x1d',b'\xc0\x0d',b'\xff\xff']]+[ans[:-6]+b'\x00\x03abc',q[:4]+b'\0\x02'+q[6:]]
 rr=ans[29:]
 def answers(n):return ans[:6]+struct.pack('!H',n)+ans[8:29]+rr*n
 bad.extend([q[:-4]+b'\xff\xff'+q[-2:],q[:-2]+b'\xff\xff'])
 bad.extend([ans+b'\0',answers(513),ans[:31]+b'\0\x1c'+ans[33:],q[:12]+(b'\x3f'+b'x'*63)*4+q[-5:],q[:-4]+b'\0\0'+q[-2:],q[:-2]+b'\0\0',q[:12]+bytes(5)])
 p.write_bytes(base[:24]+frame(answers(512)))
 assert len(rows('dns.count.answers == 512',False))==1
 def source(body,port):
  packet=bytearray(frame(body));struct.pack_into('!H',packet,50,port);return packet
 p.write_bytes(base[:24]+source(q,5353)+source(b'\x1b\0'+answers(2)[2:],123))
 collisions=rows('dns',False)
 p.write_bytes(base[:24]+b''.join(map(frame,bad)))
 rejected=rows('dns',False)
 assert len(collisions)==2 and not rejected,(collisions,rejected)
 print('PASS DNS typed fields, filters, compressed answer and',len(bad),'invalid records')