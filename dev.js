// Local server that mimics the Vercel function.
import http from "node:http";
import { readFile } from "node:fs/promises";
import handler from "./api/investigate.js";

http.createServer(async (req, res) => {
  if (req.url === "/api/investigate") {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    req.body = raw;
    res.status = (code) => ({ json: (data) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(data)); } });
    return handler(req, res);
  }
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(await readFile(new URL("./public/index.html", import.meta.url)));
}).listen(3217, "127.0.0.1", () => console.log("http://127.0.0.1:3217"));
