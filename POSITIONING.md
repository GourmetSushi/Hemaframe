# Why use Hemaframe?

**Use it for two questions: which conversations changed, and which bytes justify this finding?** Keep Wireshark for deep protocol work. We have not demonstrated a general speed, security or analyst-productivity advantage.

## What the numbers say

Windows 11 x64, i5-12400F, 16 GB, Blood 0.0.25, TShark 5.0.1, 1 January 2027. Fresh process through exit, warm filesystem, synthetic demo repeated for larger inputs. Both returned identical ordered frame IDs and captured lengths for `tcp.port == 80 && ip.dst == 192.0.2.14`. Median milliseconds (min–max):

| Frames | Matches | Native CLI | TShark -n |
|---:|---:|---:|---:|
| 8 | 3 | 10.04 (9.73–10.74) | 130.48 (121.43–234.86) |
| 8,192 | 3,072 | 15.24 (14.73–15.56) | 213.92 (205.26–311.14) |
| 131,072 | 49,152 | 83.81 (83.10–99.33) | 1,481.48 (1,450.99–1,549.09) |

The tiny query includes startup, parsing and output, **not** cold boot or GUI readiness. Median process peak working set there was 9.07 vs 105.19 MiB, not private allocations or large-file RAM. Our local ZIP was 1,048,738 bytes; each native EXE 1,103,762 bytes. TShark's EXE alone was smaller (413,352 bytes); executable size excludes dependencies. No installed-size or GUI comparison.

Run `python native/entry_cost.py CLI TSHARK` ([raw samples](measurements/entry-windows.json), ten alternating trials) and `python native/filter_cost.py CLI TSHARK` ([raw samples](measurements/filter-windows.json), eight rotated trials), after [building](native/README.md). Each discards one warm-up per command. On the largest input, restricting TShark to Ethernet/IP/TCP lowered its median to 1,277.97 ms; turning off TCP analysis and desegmentation separately yielded 1,398.29 ms. **Different dissection and output work** remains. Neither switch isolates one bottleneck. The limited parser is a trade, not proof Blood beats C.

## What Blood buys

The [native build](native/build.py) links the same first-party Blood objects into desktop and CLI, including [MCP](native/mcp.blood). This avoids a second agent parser and makes capabilities reviewable: `evidence` takes an indexed book without filesystem effects; `serve` opens the selected file. Windows APIs, compiler runtime, optional Npcap, legacy viewers and test tooling are not all Blood. Sharing a parser is possible in other languages too.

**No demonstrated memory-safety advantage.** Typed data and explicit effects help review, not proof of bounds, resource safety or isolation. [Host entry](native/entry.blood) provides `std.Unsafe`; [Windows FFI](native/package.blood) and native parsing remain trust boundaries. Wireshark documents a BPv7 crash (CVE-2025-13674, fixed in 4.6.1) and SMPP infinite loop (fixed in 5.0.1 and 4.6.11).[5][6] Our [decoder](core/dissectors.blood) skips those dissectors, removing those specific paths at the cost of coverage. Fewer published bugs do not establish lower risk. No matched fuzzing or independent safety audit.

## Two bets for 0.6 development

1. **Windows before/after review.** Open `before.pcap`, F3 → `demo.pcap`, Swap → frame 3. Compare uses endpoint tuples, not intent. Pin and Resume keep a TCP cursor through detours. Wireshark already navigates conversations and highlights bytes.[7][8] Our bet is fewer steps, not exclusivity. Next: keep verified file handles across swaps, time first evidence on large pairs, then test against trained Wireshark users on matched cases. Require 20% lower median time without more errors before claiming productivity gains.
2. **Agent findings you can check.** On `demo.pcap`, MCP `filter_frames` → `frame_evidence(6)` → `tcp.dstport` range `[36,2]`. The [SDK test](native/mcp.test.mjs) independently reads those bytes as port 80. No AI or cloud is required. Metadata and repeated queries can still leak information. Next: bind citations to a capture digest and parser version, extend to DNS answer counts and reject stale citations. The SDK suite checks VLAN plus IPv4 options, IPv6 and a truncated frame. Keep those checks mandatory for new fields.

## Sources

[5] https://www.wireshark.org/security/wnpa-sec-2025-05.html
[6] https://www.wireshark.org/security
[7] https://www.wireshark.org/docs/wsug_html_chunked/ChUsePacketBytesPaneSection.html
[8] https://www.wireshark.org/docs/wsug_html_chunked/ChUseGoMenuSection.html
