# Selection-relative TCP context

[Wireshark request #19802](https://gitlab.com/wireshark/wireshark/-/issues/19802) describes a one-off rule that follows selection without removing adjacent packets. The issue was open when checked. Wireshark [already supports temporary and permanent coloring](https://www.wireshark.org/docs/wsug_html_chunked/ChCustColorizationSection.html). This is a narrower interaction, not general rule compatibility or a claim about what another project can implement.

Select a TCP row. Offline, click **Pin TCP** to hold that stream while selecting other rows. **Prev** and **Next** search only the filtered view, skip the current row, and wrap once. The first jump builds a list of visible positions for the pinned stream. Later jumps use binary search. A new filter or comparison invalidates that list even when the result count stays the same. Painting still compares only the displayed rows. A successful file change clears the pin. Focus marks both directions of its stream among the visible rows. Select a DNS/UDP row to see the marks disappear. F12 toggles Focus; F2 instead isolates a stream. The match uses the current capture only. It does not join IDs across files, reload bytes, scan hidden rows or change filter membership. Reused tuples are only as reliable as the underlying stream tracker.

[Live sorting #17640](https://gitlab.com/wireshark/wireshark/-/issues/17640), [filter rescans #18809](https://gitlab.com/wireshark/wireshark/-/issues/18809) and [repeated sorting #20263](https://gitlab.com/wireshark/wireshark/-/issues/20263) were closed when checked. Treat them as regression scenarios, not current competitive claims. Before shipping live sorting, test repeated sort changes, cancellation, frame identity and drop counts under load.

The reusable Blood functions in `core/packet.blood` require no network or filesystem service. `python core/test.py` exercises them independently. The native renderer uses them only for displayed rows. `python native/focus_test.py <path-to-Hemaframe.exe>` checks the demo on an isolated desktop via PrintWindow. It does not verify physical screen presentation. No measured speed advantage is implied.

## The eight-packet lab

Use the native development build, not alpha.21. No capture is required. All offsets below count from zero at the start of the Ethernet frame. The supplied synthetic trace illustrates evidence limits; it is not a real incident.

1. Select frame 6, **Destination port**. The Ethernet header is 14 bytes, IPv4 here is 20, and the TCP destination port starts two bytes later. At 36–37, `00 50` means 80. The payload, not the port, shows `GET /index HTTP/1.1` and `Host: lab.example`. Click **Pin TCP**.
2. Inspect frames 1 and 2. The UDP endpoints reverse, transaction IDs and questions match. The response has RCODE 0 and ANCOUNT `00 00` at 48–49. This is not NXDOMAIN. It did not supply an address in an answer record. A cache or hosts file could explain the request; neither is proved.
3. From frame 2, **Next** would go to frame 3. Click **Resume** instead: frame 7 contains `HTTP/1.1 200 OK`. Inspect frame 1, then press **Ctrl+G** to reach frame 8 (FIN/ACK). Resume advances in capture order, not by HTTP semantics. It stops rather than wrapping.

[Wireshark history and conversation jumps](https://www.wireshark.org/docs/wsug_html_chunked/ChUseGoMenuSection.html) and [marks](https://www.wireshark.org/docs/wsug_html_chunked/ChUseEditMenuSection.html) also support detours. The distinction here is an independent stream position: only a successful Resume advances it. Filtering skips hidden successors. A view with no later match leaves the position unchanged. Unpin and pin again to set a new starting point.

[Wire assertions](native/core_test.py) check the demo independently of protocol labels. [Desktop checks](native/focus_test.py) verify selection, hidden frames, keyboard and mouse behavior in an extracted build. No time savings or learning outcomes have been established.
