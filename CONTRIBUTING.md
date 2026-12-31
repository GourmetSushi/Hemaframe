# Contributing to Hemaframe

The native Windows app lives in `native/`. Start in [core](core/README.md) for protocol fields and filters, `indexer/` for capture files, and `native/desk.blood` and `native/app.blood` for drawing and input. The web viewer and WinForms workbench are separate targets.

## Report a reproducible problem

Include the tag or commit, Windows version, and exact actions, starting from `demo.pcap` where possible. Give the expected and observed frame numbers, field values or byte ranges. For a layout problem include window size and zoom. For a possible vulnerability, follow [Security](SECURITY.md) instead.

Never attach real traffic. If the demo cannot reproduce a decoder problem, supply a short generator using fictional addresses and no personal data. For an example see [the DNS fixtures](core/dns_test.py).

## Submit a change

1. Add a check that fails on the original behavior. For a new decoder, cover truncation as well as a normal frame. For a UI change, exercise input and the rendered result, not just the window title.
2. Follow the [Windows build instructions](native/README.md#developer-checks). Run relevant checks on a dedicated test machine. No live capture is required for a normal pull request.
3. Explain what changed, what you ran and what remains untested. For performance work include the input, expected output, tool versions and repeated timings. Compare equivalent results and call out differences in work performed.

Keep third-party binaries, captures and personal paths out of commits. Preserve the Apache-2.0 license and notices. Changes to CI actions should pin the full upstream commit and identify the release in a comment.
