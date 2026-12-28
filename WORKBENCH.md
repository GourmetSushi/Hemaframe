# Hemaframe 0.3.0 | Windows x64

Extract the entire ZIP. Open Hemaframe.exe for the desktop workbench or run FrameIndex.exe in a terminal for Blood alone. Both are unsigned. The desktop comparison window needs the WebView2 runtime and the included DLLs. No driver is needed for saved files.

## Start with demo.pcap

1. Open trace > demo.pcap. Eight synthetic packets should appear. Checksums are placeholders.
2. Apply `tcp.port == 80 && http` to find frames 6 and 7. Try `dns`, `ip.addr == 192.0.2.14`, `tcp.flags.syn` or `frame.number == 6`. Click Syntax for more. This is a subset, not the full Wireshark language.
3. Follow stream 0. The packet list isolates six frames while a second window shows GET /index and 200 OK. The Blood preview groups directions, sorts by sequence, drops overlapping bytes and marks gaps. A new bare SYN with a different source or sequence starts another stream. Stream IDs are local to each engine. No decryption, no complete TCP state machine. Missing handshakes, sequence ambiguity and conflicting retransmissions can affect results. Limits: 250,000 streams, 131,072 payload segments and 16 MiB unique bytes per direction for Follow.
4. Click a native row then Show frame for up to 512 bytes. Blood index skips decoding. Next/Previous move by 200 rows. Export rows saves the full current result as plain text in the background. Use a new filename. No headers or object extraction. Stop can leave partial files. Treat previews and exports as sensitive, untrusted text.
5. Compare captures opens a separate viewer for small files. It starts on a demo. Load the desired files there. The viewer does not share your workbench selection.

## Standalone Blood commands (PowerShell)

```powershell
.\FrameIndex.exe demo.pcap
.\FrameIndex.exe demo.pcap --analyze 'tcp.stream == 0'
.\FrameIndex.exe demo.pcap --follow 0
```

Discard output on error: 2 file/usage, 3 filter or mode, 4 resource limit. Index rows are frame number, packet data offset and captured size, tab-separated. Analyze adds label, stream, endpoints and summary. Use trusted static local files. The reader scans uncompressed classic pcap and pcapng Enhanced/obsolete Packet Blocks with a 1 MiB window. Simple Packet Blocks are unsupported. Each query rescans; this is not a persistent database. The desktop spools results to a temporary file up to about 2 GiB. Lines clip at 16,384 characters. No guarantee of secure erasure.

## Optional compatibility mode

Use TShark to apply `http.request && http.host == "lab.example"` to see frame 6. Each engine keeps its own draft. Press Enter after switching. TShark registry lists registered protocols, not the protocols present in your file. Full display-filter syntax and additional dissectors come from TShark, not the native implementation.

Capture requires dumpcap, Npcap and interface permissions. The app uses HEMAFRAME_WIRESHARK if configured to an absolute trusted local directory, else Program Files/Wireshark, else this workstation's isolated HermesLab/Tools/Wireshark-5.0.1-x64. Wireshark and Npcap are not included. See https://www.wireshark.org/download.html and https://www.wireshark.org/docs/man-pages/tshark.html . The UI shows summaries; it does not implement every Wireshark panel or its full interaction model. Only use trusted inputs with a maintained backend.

Live capture is opt-in. Choose Interfaces, verify the adapter number, select it, click Capture 15 s, choose a new file and confirm only if authorized. Non-promiscuous capture can still include other people's traffic. Stops at 15 seconds, 10,000 frames or the dumpcap filesize threshold, whichever comes first. Stopping or failure can leave a partial or empty file. Live testing used only three tagged UDP datagrams on Npcap loopback. Physical traffic was not recorded.

## Measurements

Windows, Blood 0.0.25 vs TShark 5.0.1, 131,072 synthetic 1,024-byte Ethernet frames, 136,314,904 bytes total. One warm-up plus five timed launches per program, alternating order with output written to a temporary file. All row numbers and sizes checked, plus Blood offsets. Earlier index-only build, independent reviewer run: 0.02923 s vs 0.79485 s median. Post-review rerun: 0.02640 s vs 0.79423 s. Includes process startup, not GUI rendering. The indexer reads container headers while TShark loads the protocol engine and extracts fields. This cannot establish equivalent dissection speed or Wireshark parity. Reproduce from source with `python indexer/bench.py FrameIndex.exe C:/path/to/tshark.exe` (supply absolute executable paths).