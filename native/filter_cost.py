"""Fresh process filter timings. Reject any mismatch in ordered IDs or lengths."""
from pathlib import Path
import hashlib, json, statistics, subprocess, sys, tempfile, time
cli, tshark = [Path(x).resolve() for x in sys.argv[1:]]
demo = (cli.parent / 'demo.pcap').read_bytes()
if hashlib.sha256(demo).hexdigest() != 'b8f0d079f2756c830b45722156a34ccf34d7a64f99302f73637baa37053c0b1c':
    raise ValueError('Use only the packaged synthetic demo')
expr = 'tcp.port == 80 && ip.dst == 192.0.2.14'
with tempfile.TemporaryDirectory() as folder:
    for repeats in (1024,16384):
        path = Path(folder) / 'synthetic.pcap'
        path.write_bytes(demo[:24]+demo[24:]*repeats)
        expected = [(8*k+frame,n) for k in range(repeats) for frame,n in ((4,54),(7,94),(8,54))]
        tail = ['-n','-r',path,'-Y',expr,'-T','fields','-e','frame.number','-e','frame.cap_len']
        commands = {
            'blood':[cli,path,'--analyze',expr],
            'tshark':[tshark,*tail],
            'limited':[tshark,'--disable-all-protocols','--enable-protocol','eth,ip,tcp',*tail],
            'no_tcp_tracking':[tshark,'-o','tcp.analyze_sequence_numbers:FALSE','-o','tcp.desegment_tcp_streams:FALSE',*tail]
        }
        samples = {name:[] for name in commands}
        names = list(commands)
        for trial in range(9):
            for name in names:
                start = time.perf_counter()
                data = subprocess.check_output(commands[name], timeout=60)
                ms = round(1000*(time.perf_counter()-start),3)
                fields = [line.split(b'\t') for line in data.splitlines()]
                rows = [(int(r[0]),int(r[2 if name=='blood' else 1])) for r in fields]
                if rows != expected:raise ValueError((name,len(rows)))
                if trial:samples[name].append(ms)
            names = names[1:]+names[:1]
        print(json.dumps(dict(frames=8*repeats,matches=len(expected),samples_ms=samples,median_ms={k:statistics.median(v) for k,v in samples.items()})))
