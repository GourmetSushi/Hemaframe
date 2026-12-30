# Analyst parity: native Windows target

Baseline: alpha.1 versus local TShark 5.0.1 (`-h`, `-z help`, `-G defaultprefs`, 3,250 `-G protocols` rows, not a count of independent dissectors). Rank combines analyst impact and prerequisites. Each row stays open until its test passes on generated or redistributable data. [1][2][3]

|Rank|Gap today → analyst need|Impact / effort|Acceptance check|
|---|---|---|---|
|1|Alpha.1 stops early; source adds opt-in segmented PCAP to catch intermittent failures. BPF via Npcap|Critical / high|[Passed on loopback](native/README.md#sustained-loopback-results): 610 s, every sequence, excluded traffic, zero reported drops, bounded sampled memory, stop/reopen. Checked valid and malformed BPF with Npcap. Physical link and mixed-load performance unverified.|
|2|[Opt-in protected sidecar](native/README.md#persistent-index); synchronous, not a large-file database|High / high|Cold/warm IDs and offsets checked. Altered, truncated, replaced and corrupt inputs rejected. Small traces can be slower.|
|3|[Tested subset](core/README.md): 29 demo queries and TSV metadata export. General strings, regex and arbitrary field registry open|Critical / high|Compare ordered IDs to `-Y` for existence, sets, ranges, CIDR, strings, multi-value inequality and precedence. Compare selected columns to `-T fields -e`; reject invalid queries.|
|4|[F2 preview and byte map](native/README.md#tcp-evidence) with gaps, conflicts and frame links. Endpoint-specific behavior open|Critical / high|Compare both directions to `-z follow,tcp,raw,0` plus known bytes for retries, gaps, wrap, reordered, conflicting and reused tuples.|
|5|F1 offline visible-set counts and comparison drill-down implemented; no expert triage, full hierarchy or live graphs|High / high|Demo checks selected totals against `-z conv,tcp`, `endpoints,ip`, `io,phs`, `io,stat,1` counts and graph bins. Compare `expert` warnings and jump to supporting frames.|
|6|Ten numeric/boolean UDP DNS fields tested for one question; compressed owner subset only. Seven TLS fields for the first record and complete single-record Hellos. No cross-record handshake assembly. Cleartext HTTP/2 preface and initial SETTINGS only. QUIC v1 long headers on UDP/443 only. Seven DHCPv4 fields, message types 1–8 with no option overload. Ethernet/IPv4 ARP fields and byte selection on tagged replies. Outer ICMPv6 header, Echo and Packet Too Big metadata. Other decodes remain partial|High / high|Check typed fields and offsets against TShark and known bytes for DNS, TLS handshake, HTTP/1.1, HTTP/2, QUIC headers, DHCP, ARP and ICMPv6. Truncate every packet at every boundary; flag unsupported link types without false decodes.|
|7|[TLS session-key import deferred](BLOCKED.md)|High / high|Use only generated sessions with explicitly supplied lab keys. Compare known plaintext, fail closed on absent/wrong keys; exclude secrets from exports, cache and MCP.|
|8|Reads PCAPNG subset, records PCAP; offline EPB comments in desktop and copy-only CLI. Opt-in three-slot PCAP ring, packet/size rotation only; time rotation and full-disk simulation open|High / high|Round-trip interface clocks, comments and bytes through TShark/editcap. Rotate across time/size limits like `-b`; test disk full and never overwrite unrelated files.|
|9|System DPI + F10 zoom. Visible 100/125/150%, capped 190% tested at 96 DPI. Native high-DPI monitors and monitor changes not verified|Medium / medium|Inspect 125/150/200% with keyboard selection, byte hit testing and visible Stop on monitor change.|

## Where to compete

Measure time to verified evidence: first live match without prefix rescans, repeated filtering, F3 baseline difference to first supporting frame, and MCP filter to desktop byte range. Keep the [checked CLI comparison](native/README.md#same-filter-checked-results) separate from general speed claims. Include negative cases: incomplete baselines, 65 matches capped at 64 MCP IDs and attempts to select another file.

## Sources

[1] https://www.wireshark.org/docs/man-pages/tshark.html
[2] https://www.wireshark.org/docs/man-pages/wireshark-filter.html
[3] https://www.wireshark.org/docs/wsug_html_chunked