# Release gates

## Native TLS session-key import

Deferred. The current `core/tls.blood` recognizes one record at a TCP payload boundary. `core/streams.blood` retains first-observed bytes and counts overlapping conflicts for investigation. Neither establishes an unambiguous TLS record sequence or traffic epoch. The HFI index and MCP service are metadata-only. No session key reader is enabled.

Before accepting secrets, require an isolated local session path with explicit input selection, a maintained TLS implementation, and generated-session tests covering incomplete and conflicting streams, key changes, absent or incorrect keys and authenticated output. Check that keys and plaintext never enter logs, indexes, exports or MCP. A parsed Hello is not a verified TLS session.
