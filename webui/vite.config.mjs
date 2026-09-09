// Vite configuration for previewing the web UI without the C++ eIM (demo
// mode). Vite is only a development file server here: the UI has no build
// step - index.html, demo-data.js and js/*.js are served as they are, the
// same files the eIM serves at /ui. Bolt.new and StackBlitz start this
// server automatically when the project is opened.
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const root = fileURLToPath(new URL(".", import.meta.url));

export default defineConfig({
  root,
  publicDir: false,
  appType: "spa",
  clearScreen: false,
  server: { port: 3000, host: true, strictPort: false, open: false },
});
