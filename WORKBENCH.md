# Hemaframe 0.4.0 preview | Windows x64

Extract the entire ZIP. Open Hemaframe.exe for the desktop workbench or run FrameIndex.exe in a terminal for Blood alone. Both are unsigned. The desktop comparison window needs the WebView2 runtime and the included DLLs. No driver is needed for saved files.

## Live inspector

Use Demo first. Select an address or port to highlight its bytes. Click the hex or ASCII pane to return to a field. Ctrl+L focuses Display. Right-click a TCP or UDP row to prepare a port filter. A port can match several conversations.

For authorized traffic only, install Npcap separately from https://npcap.com/ and click Refresh. Choose an interface, enter a capture BPF such as `udp port 53000` for your own lab traffic, and browse to a **new** .pcap file. Blank BPF records all traffic visible on that interface. Click Start capture. Pause display freezes the view, not the recorder. Stop (F8) ends recording. Reopen reads the saved file. Choose a different destination to restart. No automatic deletion. Keep captures private.

Non-promiscuous Ethernet and loopback only. No dumpcap required here. Defaults: 25,000 packets or 64 MiB. The inspector queries the Blood CLI on complete saved prefixes, so updates can lag as files grow. Limit: 100,000 matching rows; byte preview: 16 KiB per frame. PCAPNG timestamps are not shown. For large files use the CLI or Streams & export. After a disk or driver error check the destination for a partial file.

## Streams & export (separate workbench)


1. Open trace > demo.pcap. Eight synthetic packets should appear. Checksums are placeholders.
2. Apply `tcp.port == 80 && http` to find frames 6 and 7. Try `dns`, `ip.addr == 192.0.2.14`, `tcp.flags.syn == 1` or `frame.number == 6`. Click Syntax for more. This is a subset, not the full Wireshark language.
3. Follow stream 0. The packet list isolates six frames while a second window shows GET /index and 200 OK. The Blood preview groups directions, sorts by sequence, drops overlapping bytes and marks gaps. A new bare SYN with a different source or sequence starts another stream. Stream IDs are local to each engine. No decryption, no complete TCP state machine. Missing handshakes, sequence ambiguity and conflicting retransmissions can affect results. Limits: 250,000 streams, 131,072 payload segments and 16 MiB unique bytes per direction for Follow.
4. Click a native row then Show frame for up to 512 bytes. Blood index skips decoding. Next/Previous move by 200 rows. Export rows saves the full current result as plain text in the background. Use a new filename. No headers or object extraction. Stop can leave partial files. Treat previews and exports as sensitive, untrusted text.
5. Compare captures opens a separate viewer for small files. It starts on a demo. Load the desired files there. The viewer does not share your workbench selection.

## Standalone Blood commands (PowerShell)

```powershell
.\FrameIndex.exe demo.pcap
.\FrameIndex.exe demo.pcap --analyze 'tcp.stream == 0'
.\FrameIndex.exe demo.pcap --follow 0
```

Discard output on error: 2 file/usage, 3 filter or mode, 4 resource limit. Index rows are frame number, packet data offset and captured size, tab-separated. Analyze adds label, stream, endpoints and summary. --inspect with the same filter adds network name and offset, transport name and offset, body start and exclusive end, ports, classic PCAP Unix microseconds (or -), source and destination. Layer offsets are relative to the frame; use the names to distinguish unavailable layers. hemaframe-cli.exe and FrameIndex.exe are identical. Use trusted static local files. The reader scans uncompressed classic pcap and pcapng Enhanced/obsolete Packet Blocks with a 1 MiB window. Simple Packet Blocks are unsupported. Each query rescans; this is not a persistent database. The separate workbench spools results to a temporary file up to about 2 GiB. Lines clip at 16,384 characters. No guarantee of secure erasure.

## Optional compatibility mode

Use TShark to apply `http.request && http.host == "lab.example"` to see frame 6. Each engine keeps its own draft. Press Enter after switching. TShark registry lists registered protocols, not the protocols present in your file. Full display-filter syntax and additional dissectors come from TShark, not the native implementation.

Legacy workbench capture requires dumpcap, Npcap and interface permissions. The app uses HEMAFRAME_WIRESHARK if configured to an absolute trusted local directory, else Program Files/Wireshark, else this workstation's isolated HermesLab/Tools/Wireshark-5.0.1-x64. Wireshark and Npcap are not included. See https://www.wireshark.org/download.html and https://www.wireshark.org/docs/man-pages/tshark.html . The UI shows summaries; it does not implement every Wireshark panel or its full interaction model. Only use trusted inputs with a maintained backend.

For that fallback only, choose Interfaces, verify the adapter number, select it, click Capture 15 s, choose a new file and confirm only if authorized. Non-promiscuous capture can still include other people's traffic. Stops at 15 seconds, 10,000 frames or the dumpcap filesize threshold, whichever comes first. Stopping or failure can leave a partial or empty file. Live testing used only three tagged UDP datagrams on Npcap loopback. Physical traffic was not recorded.

## Measurements

Windows, Blood 0.0.25 vs TShark 5.0.1, 131,072 synthetic 1,024-byte Ethernet frames, 136,314,904 bytes total. One warm-up plus five timed launches per program, alternating order with output written to a temporary file. All row numbers and sizes checked, plus Blood offsets. Live inspector development build, five samples in seconds: Blood 0.05721, 0.02996, 0.02878, 0.02849, 0.02857 (median 0.02878); TShark 0.97873, 0.84476, 0.83271, 0.83617, 0.89715 (median 0.84476). Includes process startup, not GUI rendering. The indexer reads container headers while TShark loads the protocol engine and extracts fields. This cannot establish equivalent dissection speed or Wireshark parity. Reproduce from source with `python indexer/bench.py FrameIndex.exe C:/path/to/tshark.exe` (supply absolute executable paths).