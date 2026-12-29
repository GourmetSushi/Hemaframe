# Hemaframe native Windows engineering build

First-party application code in this target is Blood. The shell calls Windows directly, not WinForms or WebView2. Npcap is optional and not redistributed. The repository also retains the previous desktop, CLI compatibility path, web viewer and MCP implementation for regression comparison. The build harness and external tests are not Blood.

## Launch

Extract the ZIP and run Hemaframe.exe. The demo opens without network activity. This local development build is unsigned. It is not the public 0.4 beta. Use short, trusted lab traces, local ASCII paths, and do not edit a file while it is open.

- Type a display filter and press Enter. Try `tcp && (http || frame.number >= 8)`. Esc clears. Click a row, then a field or byte. Up/down navigates packets, Page Up/Down pages through the first 16 KiB of bytes. F6 toggles light/dark.
- F2 isolates the selected TCP stream. For gap-marked reconstruction use `hemaframe-cli.exe demo.pcap --follow 0`.
- F3 picks a baseline and shows frames belonging to new bidirectional IP/port/transport tuples. A changed ephemeral port counts as new. F4 opens a saved capture.
- F5 opens setup. Choose an authorized interface with left/right, type a capture filter such as `udp port 53000`, press F5 and choose a **new** PCAP. This is BPF, not the display language. F7 pauses display only. F8 stops. F9 reopens the saved file. Local recording is non-promiscuous. Drivers can still deliver unrelated traffic if the filter is broad. Never share private captures.

## Offline evidence

Run `hemaframe-cli.exe --mcp demo.pcap` through an MCP stdio client. The operator chooses the file at process startup. `capture_summary`, `frame_evidence` and `filter_frames` return metadata, offsets and at most 64 frame numbers per query. No capture or file-opening tool is exposed. Only use a trusted client; metadata and responses to filter queries can reveal sensitive information. No Node runtime is required.

## Limits

Session index: up to 250,000 decoded records in memory, not persisted. Live: 100,000 packets or 64 MiB. Capture polling, file I/O and drawing share a thread. The index grows by one row per saved record; filters run on metadata, without rereading previous packets. No guarantee of lossless sustained capture. PCAPNG times, full Wireshark filter semantics and high-DPI behavior are not established. CLI protocol support is partial.

## Developer checks

Windows x64, Blood 0.0.25, LLVM clang and MinGW GCC. In the checkout run `python native/build.py`. Executables appear in `build/blood/`. `python native/core_test.py build/blood/hemaframe-cli.exe`, `python native/desktop_test.py build/blood/Hemaframe.exe` and `node native/mcp.test.mjs build/blood/hemaframe-cli.exe` exercise native code. The last test requires the locked Node SDK. Only on an authorized machine with Npcap: `python native/live_test.py build/blood/Hemaframe.exe` runs a controlled loopback capture with ephemeral UDP endpoints. No physical traffic is needed.
