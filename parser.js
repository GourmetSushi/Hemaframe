let wasm, ptr;
function init(buf) {
  wasm = new WebAssembly.Instance(new WebAssembly.Module(buf)).exports;
  ptr = wasm.blood_alloc(262144, 16);
  if (!ptr) throw Error("Unable to allocate decoder");
}
function decode(a) {
  const d = new DataView(a.buffer, a.byteOffset, a.length),
    frames = [];
  let off = 0,
    le = true,
    links = [],
    blocks = 0;
  const need = (ok, msg = "Truncated or inconsistent capture") => {
    if (!ok) throw Error(msg + " at byte " + off);
  };
  const u = (i) => d.getUint32(i, le),
    s = (i) => d.getUint16(i, le);
  function add(pos, len, total, time, link) {
    need(
      len <= 262144 && len <= total && pos + len <= a.length,
      "Invalid length or frame exceeds 256 KiB",
    );
    need(frames.length < 30000, "30,000 frame limit");
    frames.push(
      packet(a.subarray(pos, pos + len), link, time, total, frames.length + 1),
    );
  }
  need(a.length >= 24);
  let magic = d.getUint32(0);
  if (magic === 0x0a0d0d0a) {
    while (off < a.length) {
      need(++blocks <= 100000 && off + 12 <= a.length);
      if (d.getUint32(off) === magic) {
        let m = d.getUint32(off + 8);
        need(m === 0x1a2b3c4d || m === 0x4d3c2b1a);
        le = m === 0x4d3c2b1a;
        links = [];
      }
      let k = u(off),
        size = u(off + 4),
        end = off + size - 4;
      need(
        size >= 12 && size % 4 === 0 && end + 4 <= a.length && u(end) === size,
      );
      if (k === magic) need(size >= 28 && s(off + 12) === 1);
      else if (k === 1) {
        need(size >= 20);
        let l = { link: s(off + 8), snap: u(off + 12), unit: 1e6, delta: 0 };
        for (let i = off + 16; i < end; ) {
          need(i + 4 <= end);
          let opt = s(i),
            n = s(i + 2);
          i += 4;
          need(i + n <= end);
          if (!opt) break;
          if (opt === 9) {
            need(n === 1);
            let v = a[i];
            l.unit = v < 128 ? 10 ** v : 2 ** (v - 128);
          }
          if (opt === 14) {
            need(n === 8);
            l.delta = Number(d.getBigInt64(i, le));
          }
          i += Math.ceil(n / 4) * 4;
        }
        links.push(l);
      } else if (k === 6 || k === 2) {
        need(size >= 32);
        let l = links[k === 6 ? u(off + 8) : s(off + 8)],
          n = u(off + 20);
        need(l && off + 28 + n <= end);
        need(!l.snap || n <= l.snap, "Frame exceeds interface snapshot length");
        add(
          off + 28,
          n,
          u(off + 24),
          l.delta + (u(off + 12) * 4294967296 + u(off + 16)) / l.unit,
          l.link,
        );
      } else if (k === 3)
        throw Error(
          "Simple Packet Blocks have no timestamp. Convert to classic pcap first.",
        );
      off = end + 4;
    }
  } else {
    need(
      [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magic),
      "Expected pcap or pcapng",
    );
    le = [0xd4c3b2a1, 0x4d3cb2a1].includes(magic);
    need(s(4) === 2 && s(6) === 4);
    const snap = u(16);
    need(snap > 0, "Invalid snapshot length");
    let link = u(20) & 65535,
      unit = [0xa1b23c4d, 0x4d3cb2a1].includes(magic) ? 1e9 : 1e6;
    off = 24;
    while (off < a.length) {
      need(off + 16 <= a.length);
      let n = u(off + 8);
      need(n <= snap, "Frame exceeds snapshot length");
      need(u(off + 4) < unit);
      add(off + 16, n, u(off + 12), u(off) + u(off + 4) / unit, link);
      off += 16 + n;
    }
  }
  if (!frames.length) throw Error("No supported packet records");
  return frames;
}
// Header evidence only. Without walking OPT records we cannot infer extended RCODE.
function dnsSummary(flags, answers, additional) {
  const low = flags & 15, opcode = (flags >> 11) & 15;
  const status = opcode || additional ? `Header RCODE ${low}` :
    ({0:"NOERROR", 2:"SERVFAIL", 3:"NXDOMAIN"})[low] || `RCODE ${low}`;
  return [status, `${answers} answer${answers === 1 ? "" : "s"} declared`,
    flags & 512 ? "truncated" : "", opcode ? `opcode ${opcode}` : "",
    additional ? "extended code not checked" : ""].filter(Boolean).join(" · ");
}
function packet(b, link, time, total, id) {
  new Uint8Array(wasm.memory.buffer, ptr, b.length).set(b);
  const layer = (x) => wasm.layer(ptr, b.length, link, x),
    n = layer(0);
  const fields = [],
    f = (k, v, i, len) => fields.push([k, String(v), i, len]);
  let p = {
    id,
    time,
    total,
    bytes: b,
    src: "?",
    dst: "?",
    proto: "RAW",
    fields,
    info: "Link " + link + " or truncated frame",
    flow: "",
  };
  const u = (i) => b[i] * 256 + b[i + 1],
    hex = (i) => i.toString(16).padStart(2, "0"),
    mac = (i) => Array.from(b.slice(i, i + 6), hex).join(":");
  if (n < 0) return p;
  if (!n && b.length === 0) return p;
  if (link === 1) {
    p.src = mac(6);
    p.dst = mac(0);
    f("Destination MAC", p.dst, 0, 6);
    f("Source MAC", p.src, 6, 6);
    for (let i = 14; i < n; i += 4) f("VLAN ID", u(i) & 4095, i, 2);
    f("EtherType", "0x" + u(n - 2).toString(16), n - 2, 2);
    p.proto = "ETH";
    p.info = "Type 0x" + u(n - 2).toString(16);
  }
  const v = b[n] >> 4;
  if (
    link === 1 &&
    u(n - 2) === 2054 &&
    n + 28 <= b.length &&
    u(n) === 1 &&
    u(n + 2) === 2048 &&
    b[n + 4] === 6 &&
    b[n + 5] === 4
  ) {
    p.proto = "ARP";
    p.src = b.slice(n + 14, n + 18).join(".");
    p.dst = b.slice(n + 24, n + 28).join(".");
    p.info = "Operation " + u(n + 6);
    f("Operation", u(n + 6), n + 6, 2);
    f("Sender IP", p.src, n + 14, 4);
    f("Target IP", p.dst, n + 24, 4);
    return p;
  }
  if (
    ![4, 6].includes(v) ||
    (link === 1 && u(n - 2) !== (v === 4 ? 2048 : 34525))
  )
    return p;
  p.proto = "IPv" + v;
  p.info = "Fragment, invalid length or truncated";
  let t = layer(1);
  if (t < 0) return p;
  let w = v === 4 ? 4 : 16,
    at = n + (v === 4 ? 12 : 8),
    ip = (i) =>
      v === 4
        ? b.slice(i, i + 4).join(".")
        : Array.from({ length: 8 }, (_, j) => u(i + 2 * j).toString(16)).join(
            ":",
          );
  p.src = ip(at);
  p.dst = ip(at + w);
  f("Source IP", p.src, at, w);
  f("Destination IP", p.dst, at + w, w);
  let h = n + (v === 4 ? 8 : 7);
  f(v === 4 ? "TTL" : "Hop limit", b[h], h, 1);
  let proto = layer(3),
    body = layer(2),
    end = layer(4);
  p.info = "IP protocol " + proto;
  if (body < 0) {
    p.info += " · invalid transport";
    return p;
  }
  p.proto = { 6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6" }[proto] || p.proto;
  if (proto === 1 || proto === 58) {
    p.info = `Type ${b[t]} code ${b[t + 1]}`;
    f("Type", b[t], t, 1);
    f("Code", b[t + 1], t + 1, 1);
  }
  if (proto !== 6 && proto !== 17) return p;
  const app = layer(5);
  let sp = u(t),
    dp = u(t + 2);
  p.sp = sp;
  p.dp = dp;
  p.transport = p.proto;
  p.flow = proto + " " + [p.src + "#" + sp, p.dst + "#" + dp].sort().join(" ");
  f("Source port", sp, t, 2);
  f("Destination port", dp, t + 2, 2);
  p.info = sp + " → " + dp + " · " + (end - body) + " B";
  if (proto === 6) {
    let flags = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
      .filter((_, i) => b[t + 13] & (1 << i))
      .join(" ");
    f("Flags", flags || "none", t + 13, 1);
    f("Sequence", u(t + 4) * 65536 + u(t + 6), t + 4, 4);
    f("Acknowledgment", u(t + 8) * 65536 + u(t + 10), t + 8, 4);
    f("Window", u(t + 14), t + 14, 2);
    f("TCP checksum", u(t + 16), t + 16, 2);
    p.info += " " + flags;
    if (app === 1) {
      p.proto = "TLS";
      p.info =
        [
          "Change cipher spec",
          "Alert",
          "Handshake",
          "Application data",
          "Heartbeat",
        ][b[body] - 20] +
        " · " +
        u(body + 3) +
        " B";
      f("Record type", b[body], body, 1);
      f("Record version", "0x" + u(body + 1).toString(16), body + 1, 2);
      f("Record length", u(body + 3), body + 3, 2);
    }
    if (app === 2) {
      let raw = b.subarray(body, Math.min(end, body + 128)),
        cut = raw.findIndex((v) => v === 13 || v === 10),
        prefix = raw.subarray(0, cut < 0 ? raw.length : cut),
        line = Array.from(prefix, (v) =>
          v >= 32 && v < 127 ? String.fromCharCode(v) : ".",
        ).join("");
      p.proto = "HTTP";
      p.info = line;
      f("First line", line, body, line.length);
    }
  } else {
    f("UDP length", u(t + 4), t + 4, 2);
    f("UDP checksum", u(t + 6), t + 6, 2);
  }
  if (app >= 0x200000) {
    const i = app - 0x200000,
      kind = b[i];
    p.proto = "DHCP";
    p.info =
      [
        null,
        "Discover",
        "Offer",
        "Request",
        "Decline",
        "ACK",
        "NAK",
        "Release",
        "Inform",
      ][kind] || `Message ${kind}`;
    f("Message type", p.info, i, 1);
    f("Transaction ID", u(body + 4) * 65536 + u(body + 6), body + 4, 4);
    f("Client address", b.slice(body + 12, body + 16).join("."), body + 12, 4);
    f(
      "Assigned address",
      b.slice(body + 16, body + 20).join("."),
      body + 16,
      4,
    );
  } else if (app >= 0x100000) {
    const typeAt = app - 0x100000;
    let i = body + 12,
      q = [];
    while (i < typeAt - 1) {
      let z = b[i++];
      q.push(
        Array.from(b.subarray(i, i + z), (v) =>
          v > 32 && v < 127 && v !== 46 && v !== 92
            ? String.fromCharCode(v)
            : "\\" + v.toString().padStart(3, "0"),
        ).join(""),
      );
      i += z;
    }
    f("DNS flags", u(body + 2), body + 2, 2);
    f("Questions", u(body + 4), body + 4, 2);
    f("Answers", u(body + 6), body + 6, 2);
    f("Question type", u(typeAt), typeAt, 2);
    f("Question class", u(typeAt + 2), typeAt + 2, 2);
    if (!q.length) q.push(".");
    p.proto = "DNS";
    p.info = (b[body + 2] & 128 ? "Response " : "Query ") + q.join(".");
    if (b[body + 2] & 128) {
      f("Header RCODE", b[body + 3] & 15, body + 3, 1);
      p.info += " · " + dnsSummary(u(body + 2), u(body + 6), u(body + 10));
    }
    f("DNS ID", u(body), body, 2);
    f("Question", q.join("."), body + 12, i - body - 11);
  }
  if (end > body) f("Payload", `${end - body} bytes`, body, end - body);
  return p;
}
function demo() {
  const be = (n) => [n >> 8, n & 255],
    le = (n) => [n, n >> 8, n >> 16, n >> 24],
    a = [
      ...le(0xa1b2c3d4),
      2,
      0,
      4,
      0,
      ...Array(8).fill(0),
      255,
      255,
      0,
      0,
      1,
      0,
      0,
      0,
    ],
    txt = (s) => [...s].map((c) => c.charCodeAt(0));
  let i = 0;
  const seq=[1,1];
  function frame(back, udp, flags, body) {
    let s = [192, 0, 2, 14],
      d = udp ? [192, 0, 2, 53] : [198, 51, 100, 27],
      x = udp ? 53302 : 49155,
      y = udp ? 53 : 80;
    let tcp = udp
      ? [...be(body.length + 8), 0, 0]
       : [0, 0, ...be(seq[Number(back)]), 0, 0, ...be(flags&16?seq[Number(!back)]:0), 80, flags, 32, 0, 0, 0, 0, 0];
    if(!udp) seq[Number(back)] += body.length + ((flags & 3) ? 1 : 0);
    let raw = [
      2,
      0,
      0,
      0,
      0,
      2,
      2,
      0,
      0,
      0,
      0,
      1,
      8,
      0,
      69,
      0,
      ...be(24 + tcp.length + body.length),
      0,
      i,
      64,
      0,
      64,
      udp ? 17 : 6,
      0,
      0,
      ...(back ? d : s),
      ...(back ? s : d),
      ...be(back ? y : x),
      ...be(back ? x : y),
      ...tcp,
      ...body,
    ];
    a.push(
      ...le(1700000000),
      ...le([0, 17300, 21200, 53000, 53500, 60200, 154500, 182000][i++]),
      ...le(raw.length),
      ...le(raw.length),
      ...raw,
    );
  }
  for (let r of [0, 1])
    frame(r, true, 0, [
      1,
      2,
      r ? 129 : 1,
      0,
      0,
      1,
      0,
      0,
      0,
      0,
      0,
      0,
      3,
      ...txt("lab"),
      7,
      ...txt("example"),
      0,
      0,
      1,
      0,
      1,
    ]);
  frame(0, false, 2, []);
  frame(1, false, 18, []);
  frame(0, false, 16, []);
  frame(0, false, 24, txt("GET /index HTTP/1.1\r\nHost: lab.example\r\n\r\n"));
  frame(1, false, 24, txt("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"));
  frame(1, false, 17, []);
  return new Uint8Array(a);
}
// Only return counts, protocol enums and 1-based frame references. Never project free text.
function evidence(current, baseline = null) {
  const known = new Set((baseline || []).map((p) => p.flow).filter(Boolean));
  const currentKeys = new Set(current.map(p => p.flow).filter(Boolean));
  const shared = baseline ? [...known].filter(key => currentKeys.has(key)).length : null;
  const novel = baseline
    ? current.filter((p) => p.flow && !known.has(p.flow))
    : [];
  const categories = new Set(
    [...current, ...(baseline || [])].map((p) => p.proto),
  );
  return {
    frames: current.length,
    shared,
    baselineOnly: baseline ? known.size - shared : null,
    excluded: current.filter(p => !p.flow).length,
    baselineExcluded: baseline ? baseline.filter(p => !p.flow).length : null,
    baseline: baseline?.length ?? null,
    newConversations: new Set(novel.map((p) => p.flow)).size,
    newPackets: novel.map((p) => p.id),
    changes: Array.from(categories, (protocol) => {
      const rows = current.filter((p) => p.proto === protocol);
      const before = baseline
        ? baseline.filter((p) => p.proto === protocol).length
        : null;
      return {
        protocol,
        before,
        now: rows.length,
        delta: baseline ? rows.length - before : null,
        first: rows[0]?.id ?? null,
      };
    }),
  };
}