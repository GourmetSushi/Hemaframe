# Where time goes in a packet investigation

## Optional viewer: filtering decoded rows

`node viewer-bench.mjs` from the repository root needs Git history through 66c36f2. Run only in a trusted checkout: it executes the filter functions from that revision and the working tree in Node, with rendering stubbed out. Two warmups then nine samples per version, baseline first; ordered frame IDs checked after every call. [Local raw milliseconds, median and median absolute deviation](measurements/viewer-local.json). Repeated synthetic metadata (3k and 30k rows), not real traces. At 30k rows `proto:tcp port:80` went from 7.47 to 1.15 ms median; invalid input was already near timer resolution. This measures moving term parsing out of the row loop, not file reads, native Blood, Edge responsiveness or Wireshark performance.


Windows 11 x64, i5-12400F, 16 GB RAM. Hemaframe native alpha.22 candidate vs TShark 5.0.1. [Raw measurements](measurements/alpha22.json). Local timings, not a guarantee. The workstation was not reserved exclusively for benchmarking.

## Finding the same packets

Filter: `tcp.port == 80 && ip.dst == 192.0.2.14`. Fresh CLI processes, no name resolution in TShark, one warm-up, eight timed runs per mode with rotating order. Times include startup, reading, analysis and collecting output. Each run must return every expected frame number and captured length in order. The input repeats the bundled eight-packet demo, including addresses, sequence numbers and timestamps. It is not representative of diverse production traffic.

|Frames|Matches|Blood scan|TShark default¹|Ethernet/IP/TCP only²|TCP tracking options off³|
|---:|---:|---:|---:|---:|---:|
|8192|3072|15.57 ms|226.63 ms|216.88 ms|214.75 ms|
|131072|49152|84.55 ms|1488.15 ms|1253.32 ms|1415.88 ms|

¹ Installed defaults with `-n`. ² `--disable-all-protocols --enable-protocol eth,ip,tcp`. ³ Separate run disabling `tcp.analyze_sequence_numbers` and `tcp.desegment_tcp_streams`. These are diagnostic controls, not recommendations for normal analysis.

On the larger input the default TShark command took 17.6 times as long as the Blood scan. Restricting enabled protocols reduced TShark time by 15.8%; changing the two TCP options reduced it by 4.9%. These savings overlap and must not be added. This establishes a cost for additional analysis here, not the cause of the entire difference. Hemaframe extracts a much narrower field set, while its CLI prints extra columns. No GUI comparison, equivalent full dissection or language-only effect is established.

A separate five-sample [cache test](native/cache_bench.py) on the same large fixture found that exporting matching rows from the protected index took 94.39 ms versus 88.47 ms for a fresh scan. Building that index took 153.41 ms. For a single export, use the scan.

## Following a sparse stream

Alpha.21 walked intervening rows on every jump. Alpha.22 collects visible positions for one pinned stream on first use and uses binary search thereafter. Filtering or comparing expires the positions. This exchanges a first-pass scan and one position per match for less repeated work.

|Frames|First filtered jump, .21 / .22|Repeated filtered jump, .21 / .22|
|---:|---:|---:|
|131072|8.22 / 6.82 ms|9.89 / 5.16 ms|
|250000|10.77 / 8.81 ms|11.48 / 5.30 ms|

Synthetic stream endpoints surround repeated ACKs from a different stream. `frame.number != 2` hides one intervening packet. We alternate Home and End and check the destination frame each time. Timings run from posting the key to observing the updated title on a separate Windows desktop, with 1 ms polling. They include event handling and redraw work, not physical display latency. One run per version and size, old build first, median of 12 jumps after two warm-ups. First jumps are individual observations. This deliberately sparse case favors the index; dense-stream latency is not established. The 250,000-row result is 54% lower median repeated jump time **versus Hemaframe alpha.21**, not versus Wireshark.

## Reproduce on a dedicated Windows test host

Use the packaged CLI next to `demo.pcap` and supply the TShark path. Use the same alpha.22 benchmark script against both extracted desktop versions. Desktop tests start a real executable even on a non-input desktop.

```powershell
python native/filter_cost.py $cli $tshark
python native/cache_bench.py $cli $tshark
$env:HEMAFRAME_DESKTOP_TESTS = '1'
foreach ($n in 131072,250000) {
  $env:HF_ROWS = "$n"
  python native/focus_test.py $oldDesktop --bench
  python native/focus_test.py $newDesktop --bench
}
```
