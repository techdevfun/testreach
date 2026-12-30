#!/usr/bin/env node
// Preflight: scan public files before they leave the machine.
// Catches non-ASCII text, em dashes, internal working names, a global
// npm install instruction, and secret-shaped strings. Exits 1 on any
// hit and names the file and line.
//
// Usage: node scripts/preflight.js [root]

import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const root = process.argv[2] ? path.resolve(process.argv[2]) : path.dirname(scriptDir);

const SKIP_DIRS = new Set(["node_modules", "dist", ".git"]);
const BINARY_EXT = new Set([".gif", ".png", ".jpg", ".jpeg", ".ico", ".zip", ".pdf"]);

// Internal working names, assembled from fragments so this file does
// not itself contain them.
const INTERNAL = [
  ["flagship", "queue"].join("-"),
  ["BLUE", "PRINT"].join(""),
  ["competitor", "scan"].join("-"),
  ["CHECKLIST", "TONG"].join("-"),
  ["tai", "khoan"].join("-"),
  ["SGH", "Asia"].join(" "),
  ["Tran", "My", "Phuc"].join(" "),
  ["Phuc", "Tran"].join(" "),
];

const SECRET_SHAPES = [
  /ghp_[A-Za-z0-9]{20,}/,
  /github_pat_[A-Za-z0-9_]{20,}/,
  /sk-[A-Za-z0-9]{20,}/,
  /AKIA[0-9A-Z]{16}/,
  /xox[baprs]-[A-Za-z0-9-]{10,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];

const GLOBAL_INSTALL = /\bnpm\s+(install|i)\s+(-g|--global)\b/;
const EM_DASH = "\u2014";

function* walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      yield* walk(path.join(dir, entry.name));
    } else if (entry.isFile()) {
      if (BINARY_EXT.has(path.extname(entry.name).toLowerCase())) continue;
      yield path.join(dir, entry.name);
    }
  }
}

const problems = [];
let scanned = 0;
for (const file of walk(root)) {
  scanned++;
  const rel = path.relative(root, file);
  const text = fs.readFileSync(file, "utf8");
  const lines = text.split("\n");
  lines.forEach((line, index) => {
    const where = `${rel}:${index + 1}`;
    if (line.includes(EM_DASH)) problems.push(`${where}: em dash (use a hyphen)`);
    for (let i = 0; i < line.length; i++) {
      if (line.charCodeAt(i) > 127) {
        problems.push(`${where}: non-ASCII character U+${line.charCodeAt(i).toString(16).toUpperCase()}`);
        break;
      }
    }
    for (const name of INTERNAL) {
      if (line.toLowerCase().includes(name.toLowerCase())) {
        problems.push(`${where}: internal working name present`);
      }
    }
    if (GLOBAL_INSTALL.test(line)) {
      problems.push(`${where}: global npm install instruction (install from source instead)`);
    }
    for (const shape of SECRET_SHAPES) {
      if (shape.test(line)) problems.push(`${where}: secret-shaped string`);
    }
  });
}

if (problems.length > 0) {
  console.error(`preflight FAILED (${problems.length} problems in ${scanned} files):`);
  for (const problem of problems) console.error(`  ${problem}`);
  process.exit(1);
}
console.log(`preflight ok: ${scanned} files scanned, no violations`);
