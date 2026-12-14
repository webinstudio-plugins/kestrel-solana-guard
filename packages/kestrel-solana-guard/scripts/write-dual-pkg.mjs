import fs from "node:fs";
import path from "node:path";

const distEsm = path.resolve("dist/esm");
const distCjs = path.resolve("dist/cjs");

fs.mkdirSync(distEsm, { recursive: true });
fs.mkdirSync(distCjs, { recursive: true });

fs.writeFileSync(
  path.join(distEsm, "package.json"),
  JSON.stringify({ type: "module" }, null, 2) + "\n",
  "utf8"
);

fs.writeFileSync(
  path.join(distCjs, "package.json"),
  JSON.stringify({ type: "commonjs" }, null, 2) + "\n",
  "utf8"
);

// Ensure POSIX executable bit on CLI entrypoint where supported
const cliPath = path.join(distEsm, "cli.js");
if (fs.existsSync(cliPath)) {
  try {
    fs.chmodSync(cliPath, 0o755);
  } catch {
    // Windows chmod is a no-op; ignore safely
  }
}
