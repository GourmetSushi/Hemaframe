# Live inspector preview measurements

Windows 11 x64, i5-12400F, 16 GB RAM. Blood 0.0.25, Clang 23.1.7 and GCC 16.2.0; TShark 5.0.1. One warm-up per program, then five alternating launches. These are elapsed seconds including process startup, not GUI throughput.

## UDP port filter

Repeat the eight records after the 24-byte header of the bundled demo, preserving timestamps and addresses. Compare `hemaframe-cli.exe repeated.pcap --analyze "udp.port == 53"` with `tshark -n -r repeated.pcap -Y "udp.port == 53" -T fields -e frame.number -e frame.cap_len`. Capture stdout, split lines, stop timer, then check every frame number (1 and 2 in each group of eight) and captured size (71). Blood also emits summary fields. TShark performs more protocol work. Same selection, not equivalent dissection.

| Frames | Matches | Program | Samples | Median |
|---:|---:|---|---|---:|
| 1,024 | 256 | Blood | 0.00625, 0.00590, 0.00619, 0.00641, 0.00614 | 0.00619 |
| 1,024 | 256 | TShark | 0.13441, 0.12822, 0.13121, 0.13318, 0.13219 | 0.13219 |
| 32,768 | 8,192 | Blood | 0.02063, 0.02077, 0.02008, 0.02011, 0.02091 | 0.02063 |
| 32,768 | 8,192 | TShark | 0.54852, 0.45299, 0.42179, 0.41907, 0.42137 | 0.42179 |

This deliberately repetitive input says little about high-cardinality traffic. See [the quick start](WORKBENCH.md) for the separate frame enumeration experiment. Neither measures sustained capture, UI latency at capacity, loss under pressure or memory use.
