"""Test pipeline using generated packets only. No interface is opened."""
import os,sys,tempfile,subprocess,struct
from pathlib import Path
if not __debug__:raise RuntimeError('Do not run optimized')
ws=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as tmp:
    d=Path(tmp);trace=d/'demo.pcap'; ng=d/'piped.pcapng'
    js="const fs=require('fs');"+Path('parser.js').read_text()+"\ninit(fs.readFileSync('core.wasm'));fs.writeFileSync(process.argv[1],demo());"
    subprocess.run(['node','-e',js,trace],check=True)
    with trace.open('rb') as stream:
        subprocess.run([ws/'dumpcap.exe','-i','-','-p','-a','duration:15','-a','filesize:65536','-c','10000','-w',ng],stdin=stream,timeout=25,check=True)
    def ts(path,*args):return subprocess.check_output([ws/'tshark.exe','-nr',path,*args],timeout=25)
    assert ts(ng,'-T','fields','-e','frame.number').split()==[str(i).encode() for i in range(1,9)]
    buf=trace.read_bytes();at=24;frames=[]
    while at<len(buf):
        length=struct.unpack_from('<I',buf,at+8)[0];frames.append(buf[at:at+16+length]);at+=16+length
    def segment(start,end):
        p=bytearray(frames[5][16:]);seq=struct.unpack_from('!I',p,38)[0];p=p[:54]+p[54+start:54+end];struct.pack_into('!I',p,38,seq+start);struct.pack_into('!H',p,16,len(p)-14)
        return frames[5][:8]+struct.pack('<II',len(p),len(p))+p
    split=d/'split.pcap';a,b,c=segment(0,7),segment(7,19),segment(19,42)
    for order in [[a,b,c],[a,c,b,b]]:
        split.write_bytes(buf[:24]+b''.join(frames[:5]+order+frames[6:]))
        chunks=ts(split,'-q','-z','follow,tcp,raw,0').splitlines()
        import re
        reconstructed=b''.join(bytes.fromhex(row.decode()) for row in chunks if re.fullmatch(rb'\t?[0-9a-fA-F]+',row))
        assert reconstructed==frames[5][70:]+frames[6][70:], reconstructed
        if len(sys.argv)>2:
            independent=subprocess.check_output([Path(sys.argv[2]).resolve(),split,'--follow','0'],env=dict(os.environ, PATH='',HEMAFRAME_WIRESHARK='disabled'))
            assert b'GET /index HTTP/1.1' in independent and b'200 OK' in independent and independent.count(b'GET /index')==1,independent[:150]
        assert reconstructed.count(b'GET /index HTTP/1.1')==1 and b'200 OK' in reconstructed,reconstructed[:400]
    print('Synthetic stdin capture and split, out-of-order, duplicate TCP checks passed')