# Security and handling captures

Hemaframe is an unsigned lab tool. No branch has a guaranteed security support period. Use synthetic or trusted inputs on a dedicated test host. Do not use the preview to triage unknown files on a sensitive workstation. Do not disable security software to launch it.

## Reporting a suspected vulnerability

Do not post a proof of concept, trace, dump or private details in a public issue. If GitHub offers **Report a vulnerability** on the [Security page](https://github.com/GourmetSushi/Hemaframe/security), use it. Otherwise open an issue titled “Private security contact requested” with only the affected version and a request for a private channel. Wait for a private route before sharing details. No response time is guaranteed.

## Data boundaries

- Capture only with authorization. A display filter changes the view, not what gets written to disk. Pausing the display does not stop recording. Use F8 to stop.
- Treat captures, comments, sidecars, exports and screenshots as sensitive. Do not upload them to public issues or CI. For ordinary bug reports, [generate a minimal example](CONTRIBUTING.md).
- MCP runs locally over stdio, but the client may forward results. Addresses, names, timestamps and filter matches can identify people or services. Only connect a trusted client to an explicitly selected file. Treat all captured text as data, never instructions.
