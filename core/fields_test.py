from pathlib import Path
import subprocess,sys,json
frozen=json.loads(Path(__file__).with_name("fields_expected.json").read_text())
exe=Path(sys.argv[1]).resolve();src=exe.parent/'demo.pcap'
fields='frame.number frame.cap_len ip.src ip.dst tcp.srcport tcp.dstport tcp.flags.syn udp.srcport udp.dstport ip.addr tcp.port tcp.flags.ack tcp.stream'.split()
for expr in ['ip','tcp.flags.syn == 1','tcp.port in {80, 441..443} and not http','udp or frame.number == 6']:
 cmd=[exe,src,'-Y',expr,'-T','fields']
 opts=[x for f in fields for x in ('-e',f)]
 def rows(args):return subprocess.check_output([*args,*opts],timeout=10).splitlines()
 actual=rows(cmd)
 if actual!=[r.encode() for r in frozen[expr]]:raise SystemExit((expr,actual))
 if len(sys.argv)>2:
  expected=rows([sys.argv[2],'-n','-r',src,'-Y',expr,'-T','fields'])
  if actual!=expected:raise SystemExit((expr,actual,expected))
 if not actual or any(len(row.split(b'\t'))!=len(fields) for row in actual):raise SystemExit('invalid field count')
for bad in [['-e','payload'],['-e','tcp.port']*40,['-e'],[]]:
 r=subprocess.run([*cmd,*bad],timeout=8,capture_output=True)
 if r.returncode!=3 or r.stdout:raise SystemExit('invalid options accepted')
print('PASS field export, empty cells and argument rejection')