"""Build a consumer without the CLI, Win32, Npcap, capture file reader or MCP."""
from pathlib import Path
import os,shutil,subprocess,tempfile,concurrent.futures
here=Path(__file__).resolve().parent
blood=os.getenv('BLOOD') or shutil.which('blood') or str(Path.home()/'.blood/extract/bin/blood.exe')
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
 p=Path(tmp)
 (p/'package.blood').write_text('Package { name: "probe", version: "0.1.0", entry: "probe.main" }\n')
 chunks=['namespace probe',(here.parent/'main.blood').read_text(encoding='utf8').split('\n',1)[1].replace('@export("layer")','')]
 chunks.extend((here/name).read_text(encoding='utf8') for name in ['packet.blood','dns.blood','tls.blood','http2.blood','quic.blood','dhcp.blood','arp.blood','icmp6.blood','filters.blood','fields.blood','streams.blood','dissectors.blood','statistics.blood','selftest.blood'])
 (p/'main.blood').write_text('\n'.join(chunks),encoding='utf8')
 def run(*args):subprocess.run(args,cwd=p,timeout=90,check=True)
 run(blood,'build','--emit','ir','-o',p/'ir')
 def obj(src):
  dest=src.with_suffix('.o');run(shutil.which('clang') or 'C:/Program Files/LLVM/bin/clang.exe','-target','x86_64-w64-windows-gnu','-Wno-override-module','-O2','-c',src,'-o',dest);return dest
 with concurrent.futures.ThreadPoolExecutor(4) as pool:objects=list(pool.map(obj,(p/'ir').glob('*.ll')))
 aliases=['-Wl,--defsym,'+n+'=__blood_default_'+n for n in ('blood_restore_abnormal_exit','blood_restore_abnormal_exit_async')]
 run('gcc',*objects,'-o',p/'probe.exe','-lws2_32','-lbcrypt','-lsynchronization',*aliases)
 run(p/'probe.exe')
 print('PASS independent Blood packet, filter, field and dissection consumer')