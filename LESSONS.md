# Regression notes

- Resetting the hash alone left a previous report in the hidden preview after file replacement. Clear the DOM, disable export, and test replacement during an unfinished digest in browser_test.py.

- A record can fit the file but exceed its declared snapshot length. Compare captured (not original) bytes to the correct interface limit; PCAPNG zero means unlimited. See spec.mjs.

- A painted toolbar mark is not a Windows icon. Check the linked executable with ExtractIconExW and query both WM_GETICON sizes on the running window. Keep both checks in the packaged input test.

- PowerShell’s default CRLF left a carriage return on the ZIP filename in Git Bash checksum verification. Write the checksum as ASCII with explicit LF and run `sha256sum -c` before upload.

- Dropping excess filter characters can leave a valid but unintended prefix. Reject incomplete input until explicit restoration or clearing; test a valid 120-character prefix with an invalid suffix against a different active result.

- A custom pane ratio can match Balanced at one size and differ after zoom. Reset to Balanced explicitly before testing its adaptive geometry.

- Hit-test only complete painted packet slots, not the spare pixels above a divider. The six 30-pixel fields are independent of the variable number of 24-pixel byte rows. Check the bottom of field six with the shortest inspector.

- Decode captured pointer coordinates before scaling. At 200%, an unsigned -1 became 32767 and moved a divider to the far edge. Test both axes at the actual scaled client size.

- Compare drew 90 pixels of text five pixels inside a 79-pixel hover target. Capture accepted clicks above and below its fill. Derive the label, fill and hit test from the same half-open bounds. Test edges, gaps and exit separately: on a non-input desktop TrackMouseEvent can queue an immediate leave after a posted move.

- A top-level STATIC window returned HTTRANSPARENT even on Close. Posted clicks and visible pixels both passed. Check native hit testing on the bitmap, parent, title bar and Close. A synchronous WM_CLOSE also destroyed the window while GetMessage waited indefinitely; verify process exit, not just disappearance.

- The top-level STATIC repainted its caption over the bitmap after SetWindowText. PrintWindow could return a correct workspace while the actual screen was gray. Keep WS_CLIPCHILDREN and run `python native/visible_test.py EXE` on an interactive Windows desktop before release (launch, parent repaint, resize, restore).

- Check both manual and limit stops. The 1 GiB stop used the generic error status and lost the latest ring slot and retained count. Large loopback records also overflowed the default Npcap buffer (267 drops at a target of 4096/s, 475 at 2048/s); ring mode now requests 16 MiB before recording. Test with `native/soak_test.py EXE 32 4096 --ring --limit`.

- A 40 ms UI timer let the capture queue overflow in a short loopback burst. Poll independently of repaint frequency. Check ordered payloads as well as driver drops (`native/soak_test.py`).
- Truncating a long BPF expression can leave a valid but broader filter. Reject the entire edit and block Start until reset. Keep `--guards` in the live test.
- Windows DPAPI accepted an extra byte after a valid protected blob. Check the complete stored envelope before decoding and reject every extra decoded byte. `native/cache_test.py` tests appended, truncated and altered sidecars. The outer checksum detects corruption, not forgery.
- Windows text mode added a carriage return to the alpha.2 checksum filename on some GNU readers. Write ASCII bytes with LF and run `sha256sum -c` against the downloaded file.
- Fingerprinting ran even if no index existed. Check the sidecar first and cap all synchronous index source reads at 256 MiB. The sparse PCAPNG regression would otherwise succeed.
- A short write to the final `.hfi` blocked every later create-new retry. Stage to a new sibling and publish without replacement only after close succeeds. Fault injection after the checksum verified a clean retry.
- A bare TCP flag tests field presence in TShark, not whether its bit is set. The old SYN predicate missed four demo frames. Keep separate differential tests for existence and `== 1`, and compare `True`/`False` in fields output.
- Rewriting aliases without token boundaries turned `ne=` into `!==`. Delimit rewritten operators and require rejection of `ne=`, `gt=` and `eq=` in both CLI builds.
- Sorting segments by sequence let a later, lower-offset overlap replace earlier evidence. Apply arrival order to a bounded byte map, retaining the first contributor and counting conflicts. `core/tcp_test.py` exercises disagreeing bytes and identical retries.
- Same-ISN SYN after reset incorrectly reused the old stream. Mark FIN/RST in the tuple tracker, test reuse, and bump the index format when stream identity changes.

### Paused capture and TCP isolation
Stopping during display pause cleared visible filtering but retained stream mode. Two unrelated four-byte payloads appeared as one eight-byte reconstruction. Reset the applied query and tab together, and require one TCP stream ID across all preview rows. The dialog loopback test repeats F2, F7, F8, F2 on two connections and checks for exactly four bytes after reopening the preview.

### Statistics limits apply per view
The initial conversation query used to gate the entire workspace. With 32,769 tuples but two hosts this hid valid endpoint data. Enter statistics on overflow without retaining partial rows. Guard empty selection and test switching views at the limit and beyond it.

The maximum unsigned timestamp is valid PCAPNG data, not a missing-value marker. Pass origin validity separately and test both maximum ticks and negative offsets. ICMP has no TCP/UDP tuple; count its protocol layer independently of port availability.

### New filter fields need cache coverage
Adding DNS to Frame without encoding it in the index made reopened queries silently disagree with fresh scans. HFI3 stores numeric DNS metadata and refuses older formats. Compare indexed and cold filters for nonzero IDs, types and response flags.

### UDP port collisions
Port-only NTP and mDNS heuristics ran before UDP DNS validation. Source ports 123 and 5353 hid valid questions sent to port 53. Give port 53 precedence, validate the question excluding both reserved endpoints (0 and 65535) for type and class, and keep collision and zero-field fixtures.

### ServerHello lengths in persistent indexes
A minimum length alone accepted an impossible one-byte extension header and partial extension entries. Share the size guard with the live parser. Test absent and empty vectors, incomplete entries and the shortest full entry at multiple session ID lengths. Query every restored field on both greetings.

### A DHCP message-type hint does not validate the option list
The layer classifier returned at option 53 and the native dissector trusted that hint. It labeled incomplete and duplicate options as DHCP. Require END, walk lengths through the last option and check padding before exposing fields. The hint also ignored the IP version. Require IPv4 for both decode and cache restore. Keep truncated records after option 53 and a valid-looking message over IPv6 in the negative suite.

### ICMP protocol numbers need the IP version
The native decoder labeled IPv4 protocol 58 as ICMPv6 and treated four bytes as a complete Echo header. Require matching IP versions and check type-specific lengths before reading the second word. Test a mismatched IP version and every short Echo and Packet Too Big header with and without IPv6 Destination Options.

### Windows device stems bypass file-only assumptions
`NUL.pcapng` returned success without leaving an annotated file. Reject case-insensitive DOS device stems in every path component before opening it, including extensions and spaces before the first dot. Test the null sink and a normal `NUL-safe.pcapng` copy; never probe physical ports.

- The source and the checked-in viewer were tested independently. A stale HTML file could pass if both still met older assertions. Check exact generated bytes without rebuilding in place; test stale and missing copies in scratch.

- Checking record bounds and original length did not enforce the snapshot limit. Test both byte orders, reset per-interface limits on a new section, allow zero only in PCAPNG and reject indexes built before validation.
