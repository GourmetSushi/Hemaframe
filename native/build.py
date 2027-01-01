from pathlib import Path
import subprocess as sp,sys,os,shutil,concurrent.futures as futures,tempfile
root=Path(__file__).resolve().parent.parent
src=root/'native'
out=root/'build'/'blood'
out.mkdir(parents=True,exist_ok=True)
blood=os.getenv('BLOOD') or shutil.which('blood') or str(Path.home()/'.blood/extract/bin/blood.exe')
clang=shutil.which('clang') or 'C:/Program Files/LLVM/bin/clang.exe'
with tempfile.TemporaryDirectory(dir=out) as d:
 tmp=Path(d);pkg=tmp/'pkg';pkg.mkdir()
 shutil.copyfile(src/'package.blood',pkg/'package.blood')
 chunks=[(root/'indexer/main.blood').read_text(encoding='utf8'),(root/'main.blood').read_text(encoding='utf8').split('\n',1)[1].replace('@export("layer")',''),(root/'indexer/analysis.blood').read_text(encoding='utf8')]
 chunks.extend((root/'core'/f).read_text(encoding='utf8') for f in ['packet.blood','dns.blood','tls.blood','http2.blood','quic.blood','dhcp.blood','arp.blood','icmp6.blood','filters.blood','fields.blood','streams.blood','dissectors.blood','statistics.blood'])
 chunks.extend(p.read_text(encoding='utf8') for p in sorted(src.glob('*.blood')) if p.name!='package.blood')
 (pkg/'main.blood').write_text('\n'.join(chunks),encoding='utf8')
 def run(*a):
  sp.run(a,cwd=pkg,check=True)
 run(blood,'check')
 if '--check' in sys.argv:sys.exit(0)
 run(blood,'build','--emit','ir','-o',tmp/'ir')
 def compile_ir(p):
  o=p.with_suffix('.o');run(clang,'-target','x86_64-w64-windows-gnu','-Wno-override-module','-O2','-c',p,'-o',o);return o
 with futures.ThreadPoolExecutor(4) as pool:objs=list(pool.map(compile_ir,sorted((tmp/'ir').glob('*.ll'))))
 aliases=['-Wl,--defsym,'+n+'=__blood_default_'+n for n in ('blood_restore_abnormal_exit','blood_restore_abnormal_exit_async')]
 # Embed the icon so shortcuts and extracted executables need no sidecar.
 for asset in ('icon.rc','Hemaframe.ico'):
  shutil.copyfile(src/asset,pkg/asset)
 run('windres','-i','icon.rc','-O','coff','-o','icon.o')
 objs.append(pkg/'icon.o')
 for name,subsystem in [('Hemaframe.exe','-mwindows'),('hemaframe-cli.exe','-mconsole')]:
  run('gcc',*objs,'-o',tmp/name,subsystem,'-lws2_32','-lbcrypt','-lcrypt32','-lcabinet','-lsynchronization','-ladvapi32','-ldwmapi','-lgdi32','-luser32','-lcomdlg32',*aliases)
  (tmp/name).replace(out/name)
 import hashlib
 fixture=bytes.fromhex((src/'demo.hex').read_text(encoding='ascii'))
 if hashlib.sha256(fixture).hexdigest()!='b8f0d079f2756c830b45722156a34ccf34d7a64f99302f73637baa37053c0b1c':
  raise SystemExit('Changed demo: verify generated fixture')
 (out/'demo.pcap').write_bytes(fixture)
 # The digest above pins the classic little-endian PCAP. Keep the first two records.
 end=24
 for _ in range(2):
  end+=16+int.from_bytes(fixture[end+8:end+12],'little')
 (out/'before.pcap').write_bytes(fixture[:end])
 shutil.copyfile(src/'README.md',out/'START-HERE.txt')
 shutil.copyfile(root/'LICENSE',out/'LICENSE')
 import zipfile
 package=root/'build'/'Hemaframe-native-windows-x64.zip'
 with zipfile.ZipFile(package,'w',zipfile.ZIP_DEFLATED) as archive:
  for name in ['Hemaframe.exe','hemaframe-cli.exe','demo.pcap','before.pcap','START-HERE.txt','LICENSE']:
   archive.write(out/name,name)
  for f in (root/'blood-notices').iterdir():
   if f.is_file():archive.write(f,f.relative_to(root))
 print(package,hashlib.sha256(package.read_bytes()).hexdigest())