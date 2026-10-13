// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Vite build of the onomondo-eim web UI (sources in webui/, output in
// webui/dist, which the eIM serves at /ui/ - see webui_path in
// doc/build.md).
//
// npm run dev / npm run preview proxy the operator ASN.1 channel (/op) to a
// running eIM (EIM_URL, default http://127.0.0.1:8080); without one the UI
// falls back to its built-in demo mode.

import path from "node:path";
import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";

const eimUrl = process.env.EIM_URL || "http://127.0.0.1:8080";
const proxy = { "/op": { target: eimUrl } };

export default defineConfig({
  // Vite resolves a relative root against the working directory, not this file
  root: path.join(import.meta.dirname, "webui"),
  // relative asset URLs: the same build works at /ui/ (eIM) and at / (preview)
  base: "./",
  plugins: [tailwindcss()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  server: { proxy },
  preview: { proxy },
});
