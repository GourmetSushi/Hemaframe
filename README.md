<img src="native/mark.png" width="72" height="72" align="right" alt="Hemaframe packet mark">

# Hemaframe

**Compare two packet captures. Find a new connection. Check the bytes.**

Hemaframe is a Windows packet analyzer written in [Blood](https://github.com/anomalyco/blood). Pin a TCP conversation, inspect unrelated traffic and resume where you left off. The desktop and CLI work offline without Wireshark, a driver or an AI account.

**[Download for Windows x64 · Desktop + CLI](https://github.com/GourmetSushi/Hemaframe/releases/latest/download/Hemaframe-windows-x64.zip)** · [CLI only](https://github.com/GourmetSushi/Hemaframe/releases/latest/download/Hemaframe-cli-windows-x64.zip) · [Checksums](https://github.com/GourmetSushi/Hemaframe/releases/latest/download/SHA256SUMS.txt) · [Release notes](https://github.com/GourmetSushi/Hemaframe/releases/latest)

Extract to a new folder and open **Hemaframe.exe**. The eight-packet demo opens automatically. Nothing records on launch. This build is unsigned. Use trusted lab captures only.

![Hemaframe desktop with the packet list, decoded fields and packet bytes for frame 6](native/workspace.png)

## Try it without capturing traffic

1. **Find the difference.** Choose **Compare** and open `before.pcap` from the ZIP. Six packets remain: one TCP conversation absent from the shorter recording. Select frame 6, then **Destination port**. The highlighted bytes `00 50` mean port 80. Press **Esc** to leave comparison.
2. **Take a detour.** Select frame 6 and click **Pin TCP**. Select DNS frame 2, then click **Resume**. You land on frame 7, the HTTP response. Select frame 1 and press **Ctrl+G** to reach frame 8. The DNS reply had no answers. It doesn't tell us where the client got the server address. [Walk through the evidence](CONTEXT.md#the-eight-packet-lab).
3. **Reproduce it.** In PowerShell inside the extracted folder:

```powershell
.\hemaframe-cli.exe demo.pcap --compare before.pcap
# new_flows=1 frames=6 first=3
```

Reverse the filenames and the count drops to zero. Comparison looks for TCP and UDP endpoint pairs, not changed payloads or suspicious intent. A different port counts as a new conversation.

<details>
<summary>Verify the download or migrate from the old workbench</summary>

```powershell
Get-FileHash .\Hemaframe-windows-x64.zip -Algorithm SHA256
```

Compare the result with the matching filename in [SHA256SUMS.txt](https://github.com/GourmetSushi/Hemaframe/releases/latest/download/SHA256SUMS.txt). A hash checks the file, not the publisher. The `-native-` ZIP is identical to the Windows ZIP. Npcap is a separate installation for live capture only.

Moving from 0.3? Extract into a fresh folder. Use `hemaframe-cli.exe` instead of `FrameIndex.exe`. The old workbench is [still available](https://github.com/GourmetSushi/Hemaframe/releases/tag/v0.3.0). [Native guide](native/README.md) · [Changelog](CHANGELOG.md) · [Development builds](https://github.com/GourmetSushi/Hemaframe/actions/workflows/check.yml)

</details>

### Follow a stream or check an agent's answer

Select frame 6 and press **F2** to isolate the stream. Press **F2** again offline to [reassemble both directions](native/README.md#tcp-evidence), then Enter to inspect a contributing frame.

For an agent, run `hemaframe-cli.exe --mcp demo.pcap` through a trusted stdio client. Ask for frame IDs with `filter_frames`, then verify one with `frame_evidence`. The client cannot start capture, choose another file or retrieve raw payloads. Filter answers can still reveal sensitive metadata.

### Inspect the evidence

Press **F1** offline after filtering or comparing. Switch between conversations, IP endpoints, protocol layers and traffic per second. Enter jumps to the first supporting frame. [Statistics semantics and limits](native/README.md#statistics).

Press **Insert** to read [packet comments](native/README.md#packet-comments). For protocol examples, see [DNS](native/README.md#dns-metadata), [TLS](native/README.md#tls-record-and-hello-metadata), [QUIC](native/README.md#quic-v1-long-headers) and [ICMPv6](native/README.md#icmpv6).

### Query the same frames from the command line

Export selected fields from SYN packets:

```powershell
.\hemaframe-cli.exe demo.pcap -Y "tcp.flags.syn == 1" -T fields -e frame.number -e ip.src -e tcp.dstport
```

### Record on an authorized interface

Native capture supports Ethernet and loopback in non-promiscuous mode. Install [Npcap](https://npcap.com/#download) separately. Press **F5**, choose the interface with the arrow keys and enter a capture filter such as `udp port 53000`. Press **F5** again and choose a new local PCAP. Generate matching traffic. **F7** pauses the display, not recording. **F8** stops and **F9** reopens the file.

![Generated loopback traffic in the downloaded app: one packet, three packets, two filtered matches and all three reopened](native/loopback.gif)

*Four snapshots of a controlled loopback test, spaced for readability. No physical interface was recorded.*

### Scope and measurements

Each saved packet adds one index entry. Changing a display filter checks indexed metadata instead of reading the entire file again. Three short loopback runs recorded all 40,000 tagged datagrams per run at roughly 16,000 packets/s. [Raw results, including the earlier loss and reproduction steps](native/README.md#controlled-capture-measurement). This measures a short local burst, not overall speed versus Wireshark.

**84.55 ms versus 1,488.15 ms** for a TCP filter on 131,072 synthetic frames. The Blood CLI and TShark 5.0.1 returned the same 49,152 frame IDs and lengths. TShark performs broader dissection. [Reproduce the comparison, including reduced TShark settings and a case where caching lost](PERFORMANCE.md).

[Segmented recording](native/README.md#segmented-recording-source-builds-after-alpha1) uses multiple files. Use F11 during setup for multiple bounded files with no automatic deletion. [The 610-second loopback test](native/README.md#sustained-loopback-results) verified 3,660,000 generated UDP packets across 147 files, with zero reported drops.

By default live sessions stop at 100,000 packets or 64 MiB. Offline indexing holds up to 250,000 records. [Persistent index](native/README.md#persistent-index): offline F7 saves a local sidecar, F11 reopens the original through it. Use local ASCII paths. Wireshark remains the better choice for broad dissection, complex filters, extensive statistics and mature TCP analysis. The native target uses Windows APIs directly. Python and JavaScript remain in build and test tooling, and the earlier mixed-language apps are retained below.

## Development

[Why Hemaframe?](POSITIONING.md) · [Singapore defensive casebook](SINGAPORE.md)

[Build and test](native/README.md#developer-checks) · [Protocol and filter reference](core/README.md) · [Performance](PERFORMANCE.md) · [Parity tests](PARITY.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache-2.0](LICENSE)

<details>
<summary>Earlier 0.4 beta and 0.3 stable: WinForms, web comparison and JavaScript MCP</summary>

Inspect live packets on Windows, follow a TCP stream or compare two traces locally. The Blood CLI reads saved captures without Wireshark.

**[Download Windows x64 live preview](https://github.com/GourmetSushi/Hemaframe/releases/download/v0.4.0-beta.1/Hemaframe-windows-x64.zip)** · [CLI only](https://github.com/GourmetSushi/Hemaframe/releases/download/v0.4.0-beta.1/Hemaframe-cli-windows-x64.zip) · [Checksums and release notes](https://github.com/GourmetSushi/Hemaframe/releases/tag/v0.4.0-beta.1)

[Legacy 0.3.0](https://github.com/GourmetSushi/Hemaframe/releases/tag/v0.3.0) · [Quick start](WORKBENCH.md) · [Filter measurements](BENCHMARKS.md)

The live inspector is a **0.4 preview**. The older stable 0.3 ZIP has the record-then-open workbench. Extract the full preview ZIP and run **Hemaframe.exe**. The binaries are unsigned.

![Hemaframe packet inspector with synthetic DNS and HTTP frames](inspector.png)

### Try it

1. **Without a driver:** click Demo, filter `tcp.port == 80 && http`, then select a port to see the matching bytes. Streams & export opens the separate workbench. Follow stream 0 there to read the demo request and response.
2. **With [Npcap](https://npcap.com/):** select an authorized interface, pick a preset or type a capture rule for your own test traffic, then click **Choose file and start** and select a new `.pcap` file. Pause display to inspect a frame without stopping the recorder. Press F8 to stop, then Reopen. A blank capture filter saves all visible traffic, not just displayed rows.
3. **To compare:** click Compare, then Show new flows. Click HTTP for the supporting frame. The optional local MCP server can report field ranges without returning packet contents.

![Loopback test: three UDP packets arrive, disappear under a TCP display filter, then reappear before Stop](live-inspector.gif)

The clip uses generated loopback traffic. It shows selected application frames, not real-time playback. The live inspector rescans complete PCAP prefixes and is intended for short investigations. Defaults: 25,000 packets or 64 MiB. The grid accepts up to 100,000 matches; use the paged workbench or CLI for larger results. Physical traffic and sustained throughput are unverified.

| Component | What actually runs |
| --- | --- |
| hemaframe-cli.exe (also FrameIndex.exe) | Blood reads PCAP/PCAPNG, labels packets, calculates field boundaries, evaluates a filter subset and reconstructs bounded TCP previews. |
| Windows inspector | WinForms calls Npcap directly in non-promiscuous mode and writes PCAP. A background Blood CLI query supplies the table. No dumpcap needed for this path. |
| Streams & export | The existing paged workbench retains optional TShark filters, registry lookup and the short dumpcap fallback. |
| Compare | WebView2 with JavaScript and Blood WebAssembly. The optional Node MCP server shares this small-file parser, not the native CLI. |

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

### Check a port finding from a report

In the standalone [comparison viewer](https://github.com/GourmetSushi/Hemaframe/releases/latest/download/Hemaframe.html), select a source or destination port and choose **Save reference**. Repeat as needed, then choose **Review references → Include capture SHA-256 → Save HTML**. The fingerprint is optional and can link reports about the same file.

The recipient opens the original capture separately, chooses **Check citation**, and pastes the report’s entire HF1 block. Hemaframe checks up to 32 distinct codes before navigating. Choose **Restore references** to merge verified port references into this session without changing the filter or selected packet. Existing entries are counted once. If the combined list exceeds 32, nothing is added. This does not import notes or save a case history. A mismatched line stops the batch. A match checks the capture fingerprint, frame, port field and two bytes, not the author or the application behind the port. With **Load demo**, try frame 6, destination port 80 (bytes 36–37), and frame 2, source port 53 (bytes 34–35).

To check one port in the Windows app, run this in the extracted folder with the bundled synthetic capture:

```powershell
.\Hemaframe.exe --cite demo.pcap HF1:b8f0d079f2756c830b45722156a34ccf34d7a64f99302f73637baa37053c0b1c:6:dst:36:80
```

Check for **Port matched** and inspect `00 50` at offsets 36–37. The demo starts on frame 6 even without a citation, so selection alone is not a successful check.

### Comparison viewer and MCP limits

The viewer compares bidirectional TCP and UDP endpoint pairs, not connection lifetimes. **Show current only** isolates packets whose pair was not in the baseline. The sidebar counts shared and baseline-only pairs separately, and lists frames without a usable pair (including other protocols). If the baseline has no comparable pairs, the action is disabled. These counts describe the supplied files, not when a service started or stopped.

For a local build, `node build.mjs --check` compares the standalone HTML byte for byte with its inputs without rewriting it. Run `node build.mjs` to regenerate it intentionally.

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

For desktop tests, extract the archive, then run `python offline_test.py path/to/Hemaframe.exe`. On a Windows host with Npcap, `python live_test.py path/to/Hemaframe.exe` explicitly starts loopback capture with a filter restricted to the test sockets. No network capture runs in hosted CI.

Independent project, not affiliated with Wireshark. Apache-2.0 for original code; see `blood-notices/` for third-party terms.

</details>