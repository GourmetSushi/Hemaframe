import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  readFileSync,
  openSync,
  closeSync,
  readSync,
  fstatSync,
} from "node:fs";
import vm from "node:vm";
const x = { TextDecoder, Uint8Array, DataView, WebAssembly };
const local = (file) => readFileSync(new URL(file, import.meta.url));
vm.runInNewContext(local("parser.js").toString(), x);
x.init(local("core.wasm"));
function capture(file) {
  const fd = openSync(file, "r");
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 33554432)
      throw Error("Expected regular capture up to 32 MiB");
    const data = new Uint8Array(stat.size);
    let at = 0;
    while (at < data.length) {
      const n = readSync(fd, data, at, data.length - at, at);
      if (!n) throw Error("Short read");
      at += n;
    }
    return x.decode(data);
  } finally {
    closeSync(fd);
  }
}
const args = process.argv.slice(2);
if (args.length < 1 || args.length > 2)
  throw Error("Supply current capture and optional baseline or --demo");
const demo = args[0] === "--demo";
if (demo && args.length !== 1) throw Error("--demo does not accept file paths");
const rows = demo ? x.decode(x.demo()) : capture(args[0]);
const baseline = demo ? rows.slice(0, 2) : args[1] ? capture(args[1]) : null;
const { newPackets, ...summary } = x.evidence(rows, baseline);
const server = new McpServer({ name: "packetfolio", version: "0.2.0" });
const reply = (data) => ({
  content: [{ type: "text", text: JSON.stringify(data) }],
});
const annotations = { readOnlyHint: true, openWorldHint: false };
server.registerTool(
  "capture_summary",
  {
    description:
      "Protocol counts and first matching frame numbers. New TCP/UDP endpoint tuples may reflect ephemeral ports, not threats. Null baseline means no comparison.",
    inputSchema: z.strictObject({}),
    annotations,
  },
  () =>
    reply({
      ...summary,
      newFrameCount: newPackets.length,
      firstNewFrames: newPackets.slice(0, 50),
    }),
);
server.registerTool(
  "frame_evidence",
  {
    description:
      "Look up a current frame by 1-based number. Offsets are zero-based within the frame. Field values and payload omitted.",
    inputSchema: z.strictObject({
      number: z.number().int().min(1).max(rows.length),
    }),
    annotations,
  },
  ({ number }) => {
    const p = rows[number - 1];
    return reply({
      number,
      protocol: p.proto,
      length: p.bytes.length,
      fields: p.fields.map(([name, , offset, length]) => ({
        name,
        offset,
        length,
      })),
    });
  },
);
await server.connect(new StdioServerTransport());
