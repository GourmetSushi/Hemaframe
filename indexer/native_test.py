import pathlib,sys,subprocess,os
if not __debug__:raise RuntimeError('Require assertions')
exe,trace=map(lambda p:pathlib.Path(p).resolve(),sys.argv[1:3])
def test(*args,code=0):
 p=subprocess.run([exe,trace,*args],capture_output=True,timeout=15,env=dict(os.environ,HEMAFRAME_WIRESHARK='disabled',PATH=''))
 assert p.returncode==code,(p.returncode,p.stderr[:200]);return p.stdout.decode().splitlines()
import tempfile
original=trace
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
 data=trace.read_bytes();trace=pathlib.Path(tmp)/'reuse.pcap'
 second=bytearray(data[24:]);second[214-24+38+3]=88
 trace.write_bytes(data+second)
 assert len(test('--analyze','tcp.stream == 1'))==6,'Reused tuple not split after new SYN'
trace=original
rows=test('--analyze','')
assert len(rows)==8 and [r.split('\t')[3] for r in rows]==['DNS','DNS','TCP','TCP','TCP','HTTP','HTTP','TCP'],rows
assert len(test('--analyze','udp.port == 53 && dns'))==2
assert len(test('--analyze','tcp.port == 80 && !http'))==4
assert len(test('--analyze','frame.number == 6 || frame.number == 7'))==2
assert len(test('--analyze','ip.addr == 192.0.2.14'))==8
assert len(test('--analyze','tcp.stream == 0'))==6
test('--analyze','tcp.port ==',code=3)
test('--analyze','udp.port == 70000',code=3)
print('Standalone Blood labels, tuples, filters and invalid expression handling passed')