import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
for (const args of [["--demo", "extra"], ["missing-file.pcap"]]) {
  const child = spawnSync(process.execPath, ["mcp.mjs", ...args], {
    timeout: 8000,
  });
  assert.equal(child.status, 1, `Unexpected exit for ${args}`);
}
const client = new Client({ name: "test", version: "1" });
await client.connect(
  new StdioClientTransport({
    command: process.execPath,
    args: ["mcp.mjs", "--demo"],
  }),
);
try {
  assert.equal((await client.listTools()).tools.length, 2);
  const text = async (name, args = {}) =>
    (await client.callTool({ name, arguments: args })).content[0].text;
  const result = JSON.parse(await text("capture_summary"));
  assert.equal(result.newConversations, 1);
  assert.equal(result.changes.find((x) => x.protocol === "HTTP").first, 6);
  const frame = JSON.parse(await text("frame_evidence", { number: 6 }));
  assert.equal(frame.protocol, "HTTP");
  assert.ok(frame.fields.length);
  for (const number of [0, 1.5, 9])
    assert.ok(
      (await client.callTool({ name: "frame_evidence", arguments: { number } }))
        .isError,
    );
  assert.doesNotMatch(
    JSON.stringify([result, frame]),
    /lab.example|192\.0|GET |HTTP\/1/,
  );
  assert.ok(
    (
      await client.callTool({
        name: "frame_evidence",
        arguments: { number: 1, path: "other" },
      })
    ).isError,
  );
  console.log(
    "SDK stdio handshake, comparison, frame and path rejection passed",
  );
} finally {
  await client.close();
}
