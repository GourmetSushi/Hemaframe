import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
let {
  instance: { exports: e },
} = await WebAssembly.instantiate(readFileSync("core.wasm"));
let ptr = e.blood_alloc(96, 16),
  data = new Uint8Array(e.memory.buffer, ptr, 96);
data.fill(0);
data.set([8, 0, 69, 0, 0, 40], 12);
data[23] = 6;
data[46] = 80;
assert.equal(e.layer(ptr, 54, 1, 0), 14);
assert.equal(e.layer(ptr, 54, 1, 1), 34);
assert.equal(e.layer(ptr, 54, 1, 2), 54);
assert.equal(e.layer(ptr, 13, 1, 0), -1);
console.log("Passed offsets");
