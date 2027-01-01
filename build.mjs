import { readFileSync as read, writeFileSync as write } from "node:fs";
write(
  "Hemaframe.html",
  read("ui.html", "utf8")
    .replaceAll("MARK64", read("native/mark.png").toString("base64"))
    .replace("/*PARSER*/", () => read("parser.js", "utf8"))
    .replace("WASM64", read("core.wasm").toString("base64")),
);