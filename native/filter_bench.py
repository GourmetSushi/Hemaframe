"""Compare warm CLI wall time. Only the checked-in synthetic demo is used."""
import hashlib, json, statistics, subprocess, sys, tempfile, time
from pathlib import Path

cli, tshark = (Path(p).resolve(strict=True) for p in sys.argv[1:3])
demo = bytes.fromhex(Path(__file__).with_name('demo.hex').read_text())
query = 'tcp.port == 80 && ip.dst == 192.0.2.14'
report = {'query':query, 'tshark':subprocess.check_output([tshark,'-v'],timeout=15).decode(errors='replace').splitlines()[0],
          'cli_sha256':hashlib.sha256(cli.read_bytes()).hexdigest(), 'runs':[]}
with tempfile.TemporaryDirectory() as tmp:
    trace = Path(tmp)/'repeat.pcap'
    for repeats in (1024, 16384):
        trace.write_bytes(demo[:24]+demo[24:]*repeats)
        expected = [(str(i+n),'198.51.100.27:80 -> 192.0.2.14:49155') for i in range(0,repeats*8,8) for n in (4,7,8)]
        commands = {'Hemaframe':[cli,trace,'--analyze',query],
                    'TShark':[tshark,'-n','-r',trace,'-Y',query,'-T','fields','-e','frame.number','-e','ip.src','-e','ip.dst','-e','tcp.srcport','-e','tcp.dstport']}
        series = {name:[] for name in commands}
        for trial in range(6):
            for name in list(commands)[::(-1 if trial%2 else 1)]:
                start = time.perf_counter()
                out = subprocess.check_output(commands[name],timeout=60)
                ms = round((time.perf_counter()-start)*1000,3)
                rows = [line.split('\t') for line in out.decode().splitlines()]
                if name=='Hemaframe':
                    got = [(r[0],r[5]) for r in rows]
                else:
                    got = [(n,f'{a}:{p} -> {b}:{q}') for n,a,b,p,q in rows]
                if got!=expected:
                    raise ValueError(f'{name}: result mismatch, got {len(got)} rows, expected {len(expected)}')
                if trial: series[name].append(ms)
        report['runs'].append({'frames':8*repeats,'matches':len(expected),'ms':series,
                               'median_ms':{k:statistics.median(v) for k,v in series.items()}})
print(json.dumps(report,indent=2))
