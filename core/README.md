# Blood source libraries

`python core/test.py` builds and runs an independent Blood consumer with no service providers, desktop, Npcap, file reader or MCP. Blood 0.0.25 builds a single compilation unit here; the files are source libraries, not separately published packages.

- Include `packet.blood` for `Frame` and endian readers. Include `icmp6.blood`, `arp.blood`, `dhcp.blood`, `quic.blood`, `http2.blood`, `tls.blood` and `dns.blood` with the root layer helpers for numeric DNS metadata. Add `filters.blood` for `parse_filter` and `accepts`. Compile into a fresh vector, discard on failure, and only evaluate successful parses. Add `fields.blood` to export the approved metadata keys.
- For dissection include the root `main.blood` packet layer without the namespace and WebAssembly export annotation, plus `dissectors.blood`. Supply a `Tracker` per capture, pass a borrowed packet and link type to `analyze`, and keep the returned owned `Frame`. The consumer smoke test covers the full packet and every truncation. These functions require no network or filesystem capabilities.
- Capture remains a platform adapter in `native/driver.blood`, not part of this pure consumer. It currently shares the Win32 service with the shell and session index. Do not link it to get offline filters.

## Tested display subset

Use `and`, `or`, `not` or `&&`, `||`, `!`, parentheses, `eq ne lt le gt ge`, `== != === !==`, ordered numeric comparisons and decimal sets such as `tcp.port in {80,443,8000..8010}`. `tcp.flags.syn` means the field exists. Use `tcp.flags.syn == 1` for set bits. For `tcp.port` or `ip.addr`, `!=` requires both values to differ; `!==` needs only one. IPv4 supports equality with CIDR, for example `ip.src == 192.0.2.0/24`.

Run `python core/filter_test.py CLI TSHARK` and `python core/fields_test.py CLI TSHARK` with executable paths. The synthetic demo is compared to [Wireshark display filter semantics](https://www.wireshark.org/docs/man-pages/wireshark-filter.html); CI uses frozen 5.0.1 IDs without TShark. No general string, regex, IPv6 address or arbitrary dissector field language. Up to 64 set entries, 128 postfix instructions and depth 32. Input limits: CLI 1024 bytes, MCP 256, desktop 120.

`hemaframe-cli.exe demo.pcap -Y "tcp.flags.syn == 1" -T fields -e frame.number -e ip.src -e tcp.dstport` emits TSV, in that argument order. Up to 32 columns. Supported: frame.number, frame.cap_len, ip.src/dst/addr, tcp.stream, TCP/UDP srcport/dstport/port, tcp.flags.syn/reset/ack/fin/push/urg. Missing values produce empty cells. Only the first decoded IP and transport layer are represented. Export loads up to 250,000 rows.