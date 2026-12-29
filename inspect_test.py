import subprocess,sys
if not __debug__: raise RuntimeError('Assertions required')
from pathlib import Path
exe,path=map(lambda p:Path(p).resolve(),sys.argv[1:3])
def query(expr):
 return subprocess.check_output([exe,path,'--inspect',expr],timeout=5).decode().splitlines()
rows=query('udp.port == 53')
assert len(rows)==2
assert rows[0].split('\t')[7:15]==['IPv4','14','UDP','34','42','71','53302','53'],rows
assert len(query('tcp && !http'))==4
print('Blood field boundaries and filtering OK')
# A complete first record may be read while the next record is being written.
for limit,expected in [(24,0),(111,1),(198,2),(110,None),(701,None)]:
 p=subprocess.run([exe,path,'--inspect','',str(limit)],capture_output=True,timeout=5)
 if expected is None:assert p.returncode==2
 else:assert p.returncode==0 and len(p.stdout.splitlines())==expected
print('Complete prefixes accepted, incomplete and out-of-file limits rejected')
