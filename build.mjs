import { readFileSync as read, writeFileSync as write } from "node:fs";
const html = read("ui.html", "utf8")
    .replaceAll("MARK64", read("native/mark.png").toString("base64"))
    .replace("/*PARSER*/", () => read("parser.js", "utf8"))
    .replace("WASM64", read("core.wasm").toString("base64"));
if (process.argv.includes("--check")) {
  if (!read("Hemaframe.html").equals(Buffer.from(html))) {
    console.error("Stale Hemaframe.html. Rebuild with node build.mjs.");
    process.exitCode = 1;
  }
} else write("Hemaframe.html", html);