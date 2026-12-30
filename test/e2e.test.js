import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const cli = path.join(repoRoot, "dist", "cli.js");

function run(args, options = {}) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    cwd: repoRoot,
    ...options,
  });
}

function tree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "testreach-e2e-"));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

test("cli --help and --version", () => {
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /testreach inventory/);
  const version = run(["--version"]);
  assert.equal(version.status, 0);
  assert.match(version.stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test("cli replay shows DENY, PASS, REVIEW and exits 0", () => {
  const result = run(["replay"]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /verdict: DENY \(exit 2\)/);
  assert.match(result.stdout, /verdict: PASS \(exit 0\)/);
  assert.match(result.stdout, /verdict: REVIEW \(exit 1\)/);
  assert.ok(!result.stdout.includes("replay-shared-credential"));
});

test("cli check on the example tree passes", () => {
  const result = run(["check", "--root", "examples"]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /testreach check: PASS/);
});

test("cli check exit codes: DENY 2, REVIEW 1, usage 64", () => {
  const denyDir = tree({
    "prod/docker-compose.yml": `services:
  api-prod:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      DB_PASSWORD: e2e-shared-credential
`,
    "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      DB_PASSWORD: e2e-shared-credential
`,
  });
  const deny = run(["check", "--root", denyDir]);
  assert.equal(deny.status, 2);
  assert.match(deny.stdout, /SHARED|shares a credential/);
  assert.ok(!deny.stdout.includes("e2e-shared-credential"));
  assert.ok(!deny.stderr.includes("e2e-shared-credential"));

  const reviewDir = tree({
    "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:latest
    environment:
      DATABASE_HOST: db.staging.internal
`,
  });
  const review = run(["check", "--root", reviewDir]);
  assert.equal(review.status, 1);
  assert.match(review.stdout, /REVIEW/);

  const usage = run(["check"]);
  assert.equal(usage.status, 64);
});

test("cli check --json --out writes a secret-free receipt", () => {
  const secret = "e2e-receipt-secret-67890";
  const dir = tree({
    "prod/docker-compose.yml": `services:
  api-prod:
    image: acme/api:1.4.2
    environment:
      DB_PASSWORD: ${secret}
`,
    "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:1.4.2
    environment:
      DB_PASSWORD: ${secret}
`,
  });
  const receiptPath = path.join(dir, "receipt.json");
  const result = run(["check", "--root", dir, "--json", "--out", receiptPath]);
  assert.equal(result.status, 2);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.verdict, "DENY");
  assert.ok(parsed.counts.findings >= 1);
  const written = fs.readFileSync(receiptPath, "utf8");
  assert.ok(!written.includes(secret));
  assert.ok(!result.stdout.includes(secret));
  assert.match(written, /sha256:[0-9a-f]{12}/);
});

test("cli inventory --json lists environments without secrets", () => {
  const result = run(["inventory", "--root", "examples", "--json"]);
  assert.equal(result.status, 0);
  const parsed = JSON.parse(result.stdout);
  const envs = new Set(parsed.items.map((i) => i.environment));
  assert.ok(envs.has("prod"));
  assert.ok(envs.has("non-prod"));
  for (const item of parsed.items) {
    assert.ok(Array.isArray(item.classificationEvidence));
  }
});

test("cli explain topics", () => {
  for (const topic of ["incident", "reach", "limits"]) {
    const result = run(["explain", topic]);
    assert.equal(result.status, 0);
    assert.ok(result.stdout.length > 200);
  }
  const bad = run(["explain", "nope"]);
  assert.equal(bad.status, 64);
});

test("cli mcp stdio: initialize, tools/list, tools/call check", () => {
  const requests = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "check", arguments: { root: path.join(repoRoot, "examples") } },
    },
  ];
  const result = run(["mcp"], {
    input: requests.map((r) => JSON.stringify(r)).join("\n") + "\n",
  });
  assert.equal(result.status, 0);
  const replies = result.stdout
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(replies.length, 3);
  assert.equal(replies[0].result.serverInfo.name, "testreach");
  assert.deepEqual(
    replies[1].result.tools.map((t) => t.name),
    ["inventory", "check", "explain"],
  );
  assert.match(replies[2].result.content[0].text, /"verdict": "PASS"/);
});

test("cli check on an empty tree is REVIEW exit 1, never PASS", () => {
  const dir = tree({});
  const result = run(["check", "--root", dir]);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /REVIEW/);
  assert.match(result.stdout, /no definition items found/);
});
