"""Opt-in driver test. Only locally generated loopback packets on a pair of bound UDP ports."""
from desktop_gate import require_desktop
require_desktop()
import socket,subprocess,sys,tempfile,time,os,secrets
from pathlib import Path
if not __debug__ or sys.argv[-1]!='--loopback-only':raise SystemExit('Requires --loopback-only')
ws=Path(sys.argv[1]).resolve()
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as a,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as b,tempfile.TemporaryDirectory(dir=os.getenv('TMPDIR')) as d:
 for s in (a,b):s.bind(('127.0.0.1',0));s.settimeout(2)
 src=a.getsockname()[1];dst=b.getsockname()[1];tag=secrets.token_bytes(16);trace=Path(d)/'loop.pcapng'
 rule=f'udp and src host 127.0.0.1 and dst host 127.0.0.1 and src port {src} and dst port {dst}'
 with subprocess.Popen([ws/'dumpcap.exe','-i',r'\Device\NPF_Loopback','-p','-f',rule,'-c','3','-a','duration:5','-w',trace],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE) as p:
  time.sleep(1)
  for i in range(3):
   msg=tag+bytes([i]);a.sendto(msg,b.getsockname());assert b.recv(80)==msg;time.sleep(.1)
  err=p.communicate(timeout=9)[1];assert p.returncode==0,err[:250]
 packets=subprocess.check_output([ws/'tshark.exe','-nr',trace,'-T','fields','-e','udp.payload']).decode().splitlines()
 assert [bytes.fromhex(x.replace(':','')) for x in packets]==[tag+bytes([i]) for i in range(3)],len(packets)
 print('Npcap loopback: 3/3 generated datagrams verified, no other frames')
 if len(sys.argv)==4:
  rows=subprocess.check_output([Path(sys.argv[2]).resolve(),trace,'--analyze','udp']).splitlines();assert len(rows)==3
  print('Native engine correctly identified all 3 live UDP packets')
