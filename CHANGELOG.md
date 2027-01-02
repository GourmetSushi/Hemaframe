# Hemaframe release history

## 0.6.0 · Evidence handoff

- Both readers reject records longer than the declared snapshot limit. PCAPNG applies the limit per interface. Reopen original files rather than loading older HFI9 indexes.

- Save field references in the offline viewer, export a printable report and optionally include the capture fingerprint. Reopen the original capture to check or restore up to 32 port references. The native desktop accepts one `--cite` reference at launch. Neither mode verifies the author.
- Compare shared and one-sided flows in the viewer. Frames without a usable TCP or UDP pair are counted separately. DNS response headers expose the reply code and declared answer count.
- Navigate filtered rows with Home and End. Inspect the field behind a byte in the hex or ASCII pane. Selected bytes and invalid filters stay distinguishable in forced colors.

- Native MCP frame evidence includes address and port byte ranges, without field values. Added an offline [Singapore triage pack](SINGAPORE.md) for manual review.

- In Compare, click Swap or press Ctrl+B to inspect packets on the other side without returning to the file picker. Esc shows the full active capture.

- Compare now counts flows present in both captures and flows seen only in the baseline. If there is a baseline-only flow, it identifies the first supporting frame in that file. Use `--diff` for the expanded CLI summary; `--compare` remains compatible.

## 0.5.1 · Windows icon

Explorer and the running desktop now use an embedded Hemaframe icon. No image file needs to travel with the executable. The portable smoke test checks both sizes of the window icon and the executable resource.

## 0.5.0 · Native Windows workspace

For trusted lab captures. Extract to a new folder rather than overwriting the older WinForms app. Use `hemaframe-cli.exe` instead of `FrameIndex.exe`. The desktop and CLI no longer need WebView2 or Wireshark. Live capture still needs separately installed Npcap. The standalone HTML viewer is unchanged.

- Compare `demo.pcap` against the bundled `before.pcap` to find six packets on one additional connection. Reverse the files to see why the order matters.

- **Resume** keeps a separate position in a pinned TCP conversation. Check unrelated traffic and press Ctrl+G to advance without stepping through your viewing history.

- Display filters now distinguish drafts from applied results. Ctrl+R restores the active expression. Unsupported or overlong input cannot apply a partial filter.

- The title controls and packet toolbar now share a single row. Drag the logo or unused space to move the window.
- Resize the packet list and field inspector by dragging their dividers. Layout offers four presets and opt-in saving of pane sizes only.
- Navigate stream evidence and PCAPNG comments by mouse or keyboard.

- **Pinned TCP conversations:** Previous and Next reuse the visible matches instead of scanning the packet list each time. The position counts only matches in the current view. [Measurements and tradeoffs](PERFORMANCE.md).
- Toolbar labels, highlights and click targets now share their bounds. Hover for shortcuts.
- Statistics now supports mouse navigation from endpoint or conversation to the first matching packet.
- Windows CI checks the portable ZIP outside the checkout, including startup, close, interleaved conversations and a 250,000-frame navigation test.

## [0.5.0-alpha.21](https://github.com/GourmetSushi/Hemaframe/releases/tag/v0.5.0-alpha.21) · Native preview

Pin one TCP conversation, inspect unrelated packets, then return to the pinned conversation without losing surrounding traffic. This is an unsigned lab build, separate from the [0.3.0 stable workbench](https://github.com/GourmetSushi/Hemaframe/releases/tag/v0.3.0).

[All earlier builds](https://github.com/GourmetSushi/Hemaframe/releases)

## Release policy

Routine changes land as commits on `main`. Identify a development build by its commit, not by the shared `-dev` label. Only published milestones get version tags and release notes. A beta means the intended workflows are ready for wider testing. A release candidate means only blocking fixes are expected.

Before publishing, check the exact commit on Windows and Linux, review the changes, exercise the packaged workflows and record limitations. For capture changes, verify live inspection, stop and reopen with controlled loopback traffic. Publish the tested ZIP and its SHA-256 together. Retest the anonymous download against the original build digest before updating the recommended link. Never move published tags.