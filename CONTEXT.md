# Selection-relative TCP context

[Wireshark request #19802](https://gitlab.com/wireshark/wireshark/-/issues/19802) describes a one-off rule that follows selection without removing adjacent packets. The issue was open when checked. Wireshark [already supports temporary and permanent coloring](https://www.wireshark.org/docs/wsug_html_chunked/ChCustColorizationSection.html). This is a narrower interaction, not general rule compatibility or a claim about what another project can implement.

Select a TCP row. Focus marks both directions of its stream among the visible rows. Select a DNS/UDP row to see the marks disappear. F12 toggles Focus; F2 instead isolates a stream. The match uses the current capture only. It does not join IDs across files, reload bytes, scan hidden rows or change filter membership. Reused tuples are only as reliable as the underlying stream tracker.

[Live sorting #17640](https://gitlab.com/wireshark/wireshark/-/issues/17640), [filter rescans #18809](https://gitlab.com/wireshark/wireshark/-/issues/18809) and [repeated sorting #20263](https://gitlab.com/wireshark/wireshark/-/issues/20263) were closed when checked. Treat them as regression scenarios, not current competitive claims. Before shipping live sorting, test repeated sort changes, cancellation, frame identity and drop counts under load.

The reusable Blood functions in `core/packet.blood` require no network or filesystem service. `python core/test.py` exercises them independently. The native renderer uses them only for displayed rows. `python native/focus_test.py <path-to-Hemaframe.exe>` checks the demo on an isolated desktop via PrintWindow. It does not verify physical screen presentation. No measured speed advantage is implied.
