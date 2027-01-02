import { readFileSync } from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";
const x = { console, TextDecoder, Uint8Array, DataView, WebAssembly };
vm.runInNewContext(readFileSync("parser.js", "utf8"), x);
x.init(readFileSync("core.wasm"));
let sample = x.decode(x.demo());
assert.equal(sample.length, 8);
assert.equal(sample[0].proto, "DNS");
assert.equal(sample[0].info, "Query lab.example");
assert.equal(sample[1].flow, sample[0].flow);
assert.equal(sample[5].proto, "HTTP");
for (const n of [0, 4, 17, 23, 26, x.demo().length - 1])
  assert.throws(() => x.decode(x.demo().slice(0, n)));
for (let p of sample)
  for (let [k, v, i, n] of p.fields)
    assert(i >= 0 && n > 0 && i + n <= p.bytes.length, k);
if (process.argv[2]) {
  let rows = x.decode(new Uint8Array(readFileSync(process.argv[2])));
  assert.equal(rows.length, Number(process.argv[3]));
  if (process.argv[2].includes("dhcp"))
    assert.ok(rows.every((p) => p.proto === "DHCP"));
  console.log(rows.map((p) => p.proto));
}
console.log("Capture tests passed");
// Differential truncation and malformed-length coverage.
let a = x.demo(),
  ok = [];
for (let i = 0; i < a.length; i++) {
  try {
    x.decode(a.slice(0, i));
    ok.push(i);
  } catch (e) {
    assert.doesNotMatch(e.message, /out of bounds|unreachable/i);
  }
}
assert.equal(ok.length, 7);
let vlan = new Uint8Array(58);
vlan.set([129, 0, 0, 7, 8, 0, 69, 0, 0, 40], 12);
vlan[27] = 6;
vlan[50] = 80;
assert.equal(x.packet(vlan, 1, 0, 58, 1).proto, "TCP");
let ipv6 = new Uint8Array(48);
ipv6.set([96, 0, 0, 0, 0, 8, 17, 64]);
ipv6[45] = 8;
assert.equal(x.packet(ipv6, 101, 0, 48, 1).proto, "UDP");
ipv6[6] = 44;
assert.equal(x.packet(ipv6, 101, 0, 48, 1).proto, "IPv6");
let arp = new Uint8Array(42);
arp.set([8, 6, 0, 1, 8, 0, 6, 4], 12);
assert.equal(x.packet(arp, 1, 0, 42, 1).proto, "ARP");
// Response interpretation must stay tied to the header, not guess why TCP followed.
function response(flags, additional=0) {
  const bytes=sample[1].bytes.slice();
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.length);
  view.setUint16(44,flags);view.setUint16(52,additional);
  return x.packet(bytes,1,0,bytes.length,2);
}
const empty=response(0x8180), nx=response(0x8183);
assert.match(empty.info,/NOERROR.*0 answer/i);
assert.match(nx.info,/NXDOMAIN/);
assert.match(response(0x8380).info,/truncat/i);
assert.match(response(0x8182).info,/SERVFAIL/);
assert.doesNotMatch(response(0x8180,1).info,/NOERROR/);
assert.doesNotMatch(response(0x8980).info,/NOERROR/);
assert.deepEqual(Array.from(nx.fields.find(f=>f[0]==='Header RCODE').slice(1)),['3',45,1]);
assert.equal(sample[0].fields.some(f=>f[0]==='Header RCODE'),false);
let seed = 471;
for (let i = 0; i < 1000; i++) {
  let frame = new Uint8Array(i % 128);
  for (let j = 0; j < frame.length; j++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    frame[j] = seed >>> 24;
  }
  if (frame.length > 14) frame.set(i % 2 ? [8, 0] : [134, 221], 12);
  let p = x.packet(frame, 1, 0, frame.length, i);
  for (let [, , at, n] of p.fields) assert(at + n <= frame.length);
}
console.log(
  "Validated all",
  a.length,
  "demo prefixes plus VLAN, IPv6, ARP and 1000 seeded frames",
);
const rootQuestion = sample[0].bytes.slice();
rootQuestion.set([0, 0, 2, 0, 1], 54);
assert.equal(
  x.packet(rootQuestion, 1, 0, rootQuestion.length, 1).info,
  "Query .",
);
function words(...values) {
  return values.flatMap((v) => [
    v & 255,
    (v >>> 8) & 255,
    (v >>> 16) & 255,
    v >>> 24,
  ]);
}
const section = words(0x0a0d0d0a, 28, 0x1a2b3c4d, 1, -1, -1, 28),
  iface = words(1, 44, 1, 65535, 65545, 3, 524302, -2, -1, 0, 44),
  block = words(6, 32, 0, 0, 2500, 0, 0, 32);
assert.equal(
  x.decode(Uint8Array.from([...section, ...iface, ...block]))[0].time,
  0.5,
);
assert.throws(() =>
  x.decode(Uint8Array.from([...section, ...iface, ...section, ...block])),
);
// The capture limit applies to captured bytes, not original wire length.
const shortSnap = x.demo();
new DataView(shortSnap.buffer).setUint32(16, 1, true);
assert.throws(() => x.decode(shortSnap), /snapshot length/);
const ngSnap = limit => Uint8Array.from([...section, ...words(1,20,1,limit,20), ...words(6,36,0,0,0,4,128,0,36)]);
assert.throws(() => x.decode(ngSnap(3)), /snapshot length/);
for (const n of [0,4]) assert.equal(x.decode(ngSnap(n)).length,1);
// Keep the fixture small: each record carries one captured byte.
const capped = new Uint8Array(24 + 30001 * 17);
capped.set(x.demo().subarray(0,24));
for (let pos=24; pos<capped.length; pos+=17) {
  capped[pos+8]=1;
  capped[pos+12]=1;
}
assert.equal(x.decode(capped.subarray(0,-17)).length,30000);
assert.throws(() => x.decode(capped.subarray(0,-1)), /Invalid length/);
assert.throws(() => x.decode(capped), /30,000 frame limit/);
console.log("PASS exact viewer cap, truncated tail and complete overflow");
const tls = sample[5].bytes.slice();
tls.set([22, 3, 3, 0, 4, 1, 0, 0, 0], 54);
assert.equal(x.packet(tls, 1, 0, tls.length, 1).proto, "TLS");
tls[57] = 255;
assert.equal(x.packet(tls, 1, 0, tls.length, 1).proto, "TCP");
assert.equal(sample[0].fields.find((v) => v[0] === "Question type")?.[1], "1");
assert.equal(sample[5].fields.find((v) => v[0] === "Window")?.[1], "8192");
// Data outside declared lengths must not affect the Blood hints.
function label(frame) {
  return x.packet(frame, 1, 0, frame.length, 1).proto;
}
tls.set([0, 38], 57);
assert.equal(label(tls), "TCP");
const shortGet = sample[5].bytes.slice();
shortGet[17] = 43;
assert.equal(label(shortGet), "TCP");
const badQ = sample[0].bytes.slice();
badQ[54] = 64;
assert.equal(label(badQ), "UDP");
badQ[54] = 3;
badQ[39]--;
assert.equal(label(badQ), "UDP");
const boot = new Uint8Array(286);
boot.set(sample[0].bytes.subarray(0, 42));
boot.set([1, 16], 16);
boot.set([0, 68, 0, 67, 0, 252], 34);
boot.set([1, 1, 6], 42);
boot.set([99, 130, 83, 99, 53, 1, 1, 255], 278);
assert.equal(label(boot), "DHCP");
boot[278] = 0;
assert.equal(label(boot), "UDP");
boot[278] = 99;
boot[283] = 10;
assert.equal(label(boot), "UDP");
boot[283] = 1;
boot[39] = 250;
assert.equal(label(boot), "UDP");
console.log("DHCP, DNS, TLS and HTTP declared-boundary checks passed");
