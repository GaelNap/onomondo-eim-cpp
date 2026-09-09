// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Zero dependency static server for previewing the onomondo-eim web UI
// without the C++ backend. The UI detects that no eIM operator endpoint is
// answering and switches to its built-in demo mode (see demo-data.js).
//
// This is the fallback for machines without npm: the default preview
// server is Vite (`npm run dev`, see vite.config.mjs), which Bolt.new and
// StackBlitz start automatically when the project is opened.
//
// Usage: node webui/serve.js   ->  http://localhost:3000

"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");

const root = __dirname;
const port = parseInt(process.env.PORT || "3000", 10);

const contentTypes = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

const server = http.createServer((req, res) => {
  let urlPath = decodeURIComponent(req.url.split("?")[0]);
  if (urlPath === "/" || urlPath === "/ui" || urlPath === "/ui/")
    urlPath = "/index.html";
  const file = path.join(root, path.normalize(urlPath));
  if (!file.startsWith(root)) {
    res.writeHead(403);
    res.end("forbidden");
    return;
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("not found");
      return;
    }
    res.writeHead(200, {
      "Content-Type": contentTypes[path.extname(file)] || "application/octet-stream",
      "Cache-Control": "no-store",
    });
    res.end(data);
  });
});

server.listen(port, "0.0.0.0", () => {
  console.log("onomondo-eim web UI preview (demo mode) on http://localhost:" + port);
  console.log("note: this serves the UI only; run the C++ eIM for the real thing");
});
