# PacketFolio

Open a pcap or pcapng offline. Click a decoded field to see the exact bytes behind it. One HTML file, no server, no capture driver.

**[Download the viewer](https://github.com/GourmetSushi/PacketFolio/releases/latest/download/PacketFolio.html)** and open the saved file in a current desktop browser with WebAssembly enabled. Tested in Microsoft Edge on Windows 11. Or clone and open `PacketFolio.html` directly.

![Synthetic DNS and HTTP traffic in PacketFolio](preview.png)

### Try it without a capture

1. The built-in synthetic sample opens automatically. Press `/`, enter `port:53` and select a DNS packet. Click a field and watch the hex and ASCII highlights.
2. Press Escape in the filter, then use the arrow keys in the packet list. Pick an HTTP packet and **Isolate conversation** to see both directions of its endpoint tuple. This is not TCP stream reassembly.
3. Drop a capture you are authorized to inspect. Combine terms with spaces: `proto:tcp port:80`, `ip:192.0.2.1`, `no:4` or free text. Addresses match the displayed form. This is not Wireshark filter syntax.

**Windows option:** [PacketFolio.exe](https://github.com/GourmetSushi/PacketFolio/releases/latest/download/PacketFolio.exe) is an unsigned launcher. It writes the same viewer to `%LOCALAPPDATA%/PacketFolio/0.1.0/PacketFolio.html` and opens your default HTML handler. No admin rights, driver or background service. Delete the launcher and this folder to remove. Prefer HTML if Windows warns about an unknown publisher.

### Scope and privacy

- Small captures: up to 32 MiB, 30,000 packets, 256 KiB per packet and 100,000 blocks. Parsing is synchronous. Use a dedicated analyzer for large files, live capture, stream reconstruction or decryption.
- Classic pcap and pcapng enhanced/obsolete packet blocks. Simple packet blocks are unsupported. Not a file validator. Ethernet/VLAN and raw IP (101); partial ARP, IPv4/6, ICMP, TCP and UDP. DNS questions and HTTP/1 first lines are heuristic. No checksum verification. The synthetic demo is for exploring the UI, not replay.
- The viewer has no upload feature or remote dependencies. Use a trusted browser profile. JSON exports contain addresses and summaries, which may be sensitive even without raw packets. Do not attach real private captures to bug reports. Use minimal synthetic examples with expected and observed behavior.

### Build and check

Blood 0.0.25 compiles the packet layer decoder to WebAssembly. JavaScript reads capture containers and renders the interface. The checked-in WASM lets you skip the first command. Use a recent Node.js, no npm packages.

```sh
blood build --cdylib --target wasm32-unknown-unknown -o core.wasm
node check.mjs && node spec.mjs && node build.mjs
```

Optional: `python browser_test.py` drives Edge on Windows and refreshes the screenshot. `python windows.py` builds the launcher with .NET Framework and checks its payload. `python fixtures.py` uses curl to fetch four pinned public Wireshark test captures into temporary storage and checks packet counts. No third-party captures are bundled.

Independent project, not affiliated with Wireshark. Apache-2.0 for original code; see `blood-notices/` for third-party terms.
