import { readFileSync as read, writeFileSync as write } from "node:fs";
write(
  "PacketFolio.html",
  read("ui.html", "utf8")
    .replace("/*PARSER*/", () => read("parser.js", "utf8"))
    .replace("WASM64", read("core.wasm").toString("base64")),
);
