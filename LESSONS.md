# Regression notes

- A 40 ms UI timer let the capture queue overflow in a short loopback burst. Poll independently of repaint frequency. Check ordered payloads as well as driver drops (`native/soak_test.py`).
- Truncating a long BPF expression can leave a valid but broader filter. Reject the entire edit and block Start until reset. Keep `--guards` in the live test.
- Windows DPAPI accepted an extra byte after a valid protected blob. Check the complete stored envelope before decoding and reject every extra decoded byte. `native/cache_test.py` tests appended, truncated and altered sidecars. The outer checksum detects corruption, not forgery.
- Windows text mode added a carriage return to the alpha.2 checksum filename on some GNU readers. Write ASCII bytes with LF and run `sha256sum -c` against the downloaded file.
- Fingerprinting ran even if no index existed. Check the sidecar first and cap all synchronous index source reads at 256 MiB. The sparse PCAPNG regression would otherwise succeed.
- A short write to the final `.hfi` blocked every later create-new retry. Stage to a new sibling and publish without replacement only after close succeeds. Fault injection after the checksum verified a clean retry.
