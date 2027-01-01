"""Offline filter contracts. No connections, name resolution or traffic replay."""
import json, struct, subprocess, sys, tempfile
from pathlib import Path

rules = json.loads(Path(__file__).with_name('triage.json').read_text())
raw = bytes.fromhex(Path(__file__).with_name('demo.hex').read_text())
syn = raw[214:268]
def packet(port, peer, flags=2):
    b = bytearray(syn)
    b[30:34] = bytes(map(int, peer.split('.')))
    b[36:38] = struct.pack('!H', port)
    b[47] = flags
    return b

# Header predicates only, no checksum assertions. Include SYN-ACK and unrelated peers.
api = '198.51.100.27'
frames = [packet(22, '8.222.218.20'), packet(443, api), packet(443, api, 18),
          packet(443, '8.222.216.144'), raw[40:111], packet(80, api, 16)]
expected = {'historical_peer':[1,4], 'edge_admin':[1], 'api_ingress':[2],
            'clinical_egress':[2,4], 'device_dns':[5], 'router_syn':[1,2,4]}
if rules.keys() != expected.keys(): raise ValueError('Missing test')
with tempfile.TemporaryDirectory() as tmp:
    p = Path(tmp)/'headers.pcap'
    p.write_bytes(raw[:24] + b''.join(struct.pack('<IIII',i,0,len(f),len(f))+f for i,f in enumerate(frames)))
    for name, expr in rules.items():
        commands = [[sys.argv[1], p, '--analyze', expr]]
        if len(sys.argv)>2: commands.append([sys.argv[2], '-n', '-r', p, '-Y', expr, '-T','fields','-e','frame.number'])
        for args in commands:
            args[0] = Path(args[0]).resolve()
            ids = [int(row.split()[0]) for row in subprocess.check_output(args,timeout=10).splitlines()]
            if ids != expected[name]: raise ValueError((name,ids))
print('PASS',len(rules),'offline triage filters, engines',len(commands))
