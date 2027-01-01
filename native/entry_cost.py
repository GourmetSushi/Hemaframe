"""Windows fresh process through result and exit, synthetic packaged demo only."""
import ctypes as c
from pathlib import Path
import hashlib, json, statistics, subprocess, sys, time

cli, tshark = (Path(arg).resolve() for arg in sys.argv[1:])
source = cli.parent / 'demo.pcap'
if hashlib.sha256(source.read_bytes()).hexdigest() != 'b8f0d079f2756c830b45722156a34ccf34d7a64f99302f73637baa37053c0b1c':
    raise ValueError('Use the packaged demo')

class Counters(c.Structure):
    _fields_ = [('size', c.c_uint32), ('faults', c.c_uint32),
                ('peak', c.c_size_t), ('rest', c.c_size_t * 7)]

expr = 'tcp.port == 80 && ip.dst == 192.0.2.14'
commands = {'native': [cli, source, '--analyze', expr],
            'tshark': [tshark, '-n', '-r', source, '-Y', expr, '-T', 'fields',
                       '-e', 'frame.number', '-e', 'frame.cap_len']}
results = {key: {'ms': [], 'peak_bytes': []} for key in commands}
for trial in range(11):
    for key in list(commands)[::(-1 if trial % 2 else 1)]:
        start = time.perf_counter_ns()
        with subprocess.Popen(commands[key], stdout=subprocess.PIPE) as proc:
            data, _ = proc.communicate(timeout=20)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            memory = Counters(c.sizeof(Counters))
            if not c.windll.psapi.GetProcessMemoryInfo(c.c_void_p(int(proc._handle)), c.byref(memory), memory.size):
                raise c.WinError()
            rows = [line.split(b'\t') for line in data.splitlines()]
            if proc.returncode or [(int(r[0]), int(r[2 if key == 'native' else 1])) for r in rows] != [(4,54),(7,94),(8,54)]:
                raise ValueError(key)
            if trial:
                results[key]['ms'].append(round(elapsed, 3))
                results[key]['peak_bytes'].append(memory.peak)
for key, values in results.items():
    values['exe_bytes'] = commands[key][0].stat().st_size
    values['median_ms'] = statistics.median(values['ms'])
    values['median_peak_bytes'] = statistics.median(values['peak_bytes'])
print(json.dumps(results, indent=2))
