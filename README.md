# Hemaframe

Follow a TCP conversation without losing the packet list. Compare two traces and give an agent frame references instead of packet contents.

**[Windows x64 desktop ZIP](https://github.com/GourmetSushi/Hemaframe/releases/latest/download/Hemaframe-windows-x64.zip)** · **[Single HTML file](https://github.com/GourmetSushi/Hemaframe/releases/latest/download/Hemaframe.html)**

Extract the ZIP and run **Hemaframe.exe**. Open `demo.pcap`, apply `tcp.port == 80 && http`, then follow stream 0. Check frames 6 and 7 against the request and response. The default Windows workbench launches directly, not in a browser. The binaries are unsigned.

**[Standalone Blood CLI](https://github.com/GourmetSushi/Hemaframe/releases/latest/download/Hemaframe-cli-windows-x64.zip)** · [Commands, limits and benchmark method](WORKBENCH.md)

| Component | What actually runs |
| --- | --- |
| FrameIndex.exe | Independent Blood reader, indexer, packet labels, filter subset and bounded TCP reconstruction. No Wireshark, JavaScript, .NET or driver required for this CLI. |
| Windows workbench | C# WinForms around that engine, paged results and background row export. Optional TShark for its full filters and protocol registry. Live capture requires dumpcap, Npcap and permission. |
| Compare captures | Embedded WebView2 or the standalone HTML, using JavaScript and Blood WebAssembly. The optional Node MCP server uses the same small-file parser. |

Three Wireshark reports influenced the design: [keep the followed stream isolated](https://gitlab.com/wireshark/wireshark/-/work_items/21889), [preserve filters across switches](https://gitlab.com/wireshark/wireshark/-/work_items/21731) and [keep navigation available while exporting](https://gitlab.com/wireshark/wireshark/-/work_items/20840). Hemaframe preserves engine drafts, not profile macros, and exports rows, not SMB objects. For deep dissection use Wireshark. This project does not claim feature parity.

![Comparing synthetic DNS and HTTP traffic](preview.png)

### Try the comparison

The demo compares eight synthetic packets against the first two DNS packets. **Show new flows** isolates packets 3–8. Click **HTTP** in the sidebar to jump to frame 6. Pick a field to highlight its bytes.

Open your own current capture, then **Choose baseline**. The sidebar compares whole captures, not the filtered view. A flow is an unordered pair of IP/port endpoints plus TCP or UDP. A changed ephemeral port counts as new. A new flow is not evidence of an attack. The protocol table counts the most specific decoded label per packet, so HTTP frames do not also count toward TCP.

1. The built-in synthetic sample opens automatically. Press `/`, enter `port:53` and select a DNS packet. Click a field and watch the hex and ASCII highlights.
2. Press Escape in the filter, then use the arrow keys in the packet list. Pick an HTTP packet and **Isolate conversation** to see both directions of its endpoint tuple. This is not TCP stream reassembly.
3. Drop a capture you are authorized to inspect. Combine terms with spaces: `proto:tcp port:80`, `ip:192.0.2.1`, `no:4` or free text. Addresses match the displayed form. This is not Wireshark filter syntax.

### Optional MCP server

Separate from the desktop window. Clone the repository, use Node.js 22 or later and run `npm ci --ignore-scripts` in the checkout. Test with `node client.test.mjs`. For a stdio client, replace the example path with the absolute path to your copy:

```json
{"mcpServers":{"hemaframe":{"command":"node","args":["C:/tools/Hemaframe/mcp.mjs","--demo"]}}}
```

Ask: “Compare protocol counts. Cite the first HTTP frame and give the offset and length of its first line.” For authorized files, replace `"--demo"` with `"C:/lab/current.pcapng", "C:/lab/baseline.pcapng"`. Baseline is optional. Restart the server to change captures.

- `capture_summary` reports protocol counts, first frame references and up to 50 new frame numbers.
- `frame_evidence` takes a 1-based packet number and returns protocol, length and zero-based field ranges. No tool accepts a file path or returns payloads, field values, addresses or raw text. The operator selects the files at startup. The server is not a sandbox for other tools in your agent.
- Even counts and lengths may be sensitive. Use a trusted local client for private data. Cloud agents may send tool results to their provider.

### Comparison viewer and MCP limits

- Small captures: up to 32 MiB, 30,000 packets, 256 KiB per packet and 100,000 blocks. Parsing is synchronous. Use a dedicated analyzer for large files, live capture, stream reconstruction or decryption.
- Classic pcap and pcapng enhanced/obsolete packet blocks. Simple packet blocks are unsupported. Not a file validator. Ethernet/VLAN and raw IP (101); partial ARP, IPv4/6, ICMP, TCP and UDP. Blood recognizes uncompressed DNS questions, DHCPv4 message types, HTTP/1 first lines and complete TLS record headers within a TCP segment. Labels are heuristic. No TLS decryption. No checksum verification. The synthetic demo is for exploring the UI, not replay.
- The viewer has no upload feature or remote dependencies. Use a trusted browser profile. JSON exports contain addresses and summaries, which may be sensitive even without raw packets. Do not attach real private captures to bug reports. Use minimal synthetic examples with expected and observed behavior.

### Build and check

Blood 0.0.25 compiles the packet layer decoder to WebAssembly. JavaScript reads capture containers and renders the interface. The checked-in WASM lets you skip the first command. Use a recent Node.js, no npm packages.

```sh
blood build --cdylib --target wasm32-unknown-unknown -o core.wasm
node check.mjs && node spec.mjs && node evidence.test.mjs && node build.mjs
```

For the native CLI use `cd indexer`, `python build.py .` and `python test.py` with Blood 0.0.25, LLVM clang and MinGW GCC on Windows x64. Return to the repository root for packaging.

Optional: `python browser_test.py` drives Edge on Windows and refreshes the screenshot. `python windows.py` downloads a hash-pinned WebView2 SDK, builds the Windows ZIP with .NET Framework and tests the desktop window. `python fixtures.py` uses curl to fetch four pinned public Wireshark test captures into temporary storage and checks packet counts. No third-party captures are bundled.

Independent project, not affiliated with Wireshark. Apache-2.0 for original code; see `blood-notices/` for third-party terms.