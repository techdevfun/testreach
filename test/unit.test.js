import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import {
  check,
  classify,
  fingerprint,
  floatingTag,
  inventoryJson,
  receipt,
  scan,
} from "../dist/core.js";
import { explain } from "../dist/explain.js";
import { handleRequest } from "../dist/mcp.js";
import { replayOk, runReplay } from "../dist/replay.js";

function tree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "testreach-unit-"));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

const PROD = `services:
  api-prod:
    image: registry.internal.example/acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      DB_PASSWORD: prod-only-credential-value
`;

function staging(environment, extra = "") {
  return `services:
  api-staging:
    image: registry.internal.example/acme/api:1.4.2
${extra}    environment:
${environment}
`;
}

test("classify: prod, non-prod, unknown and conflicting tokens", () => {
  assert.equal(classify("prod/docker-compose.yml api-prod", []).environment, "prod");
  assert.equal(classify("staging/docker-compose.yml api-staging", []).environment, "non-prod");
  assert.equal(classify("infra/docker-compose.yml api", []).environment, "unknown");
  assert.equal(classify("staging-prod/docker-compose.yml api", []).environment, "unknown");
  assert.equal(
    classify("k8s/worker.yaml Deployment/worker", ["namespace: qa"]).environment,
    "non-prod",
  );
});

test("fingerprint is truncated and stable, never the value", () => {
  const fp = fingerprint("some-secret-value");
  assert.match(fp, /^sha256:[0-9a-f]{12}$/);
  assert.equal(fp, fingerprint("some-secret-value"));
  assert.notEqual(fp, fingerprint("other-secret-value"));
});

test("floatingTag: latest and untagged float, pinned and digest do not", () => {
  assert.equal(floatingTag("acme/api:latest"), true);
  assert.equal(floatingTag("acme/api"), true);
  assert.equal(floatingTag("acme/api:1.4.2"), false);
  assert.equal(floatingTag("localhost:5000/acme/api"), true);
  assert.equal(floatingTag("acme/api@sha256:abc123"), false);
});

test("shared credential between staging and prod is DENY", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.staging.internal\n      DB_PASSWORD: prod-only-credential-value",
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.equal(result.exitCode, 2);
  assert.ok(result.findings.some((f) => f.code === "SHARED_CREDENTIAL"));
  assert.ok(result.edges.some((e) => e.type === "shared-credential"));
});

test("shared endpoint host between staging and prod is DENY", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.prod.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}",
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "SHARED_ENDPOINT"));
  assert.ok(result.edges.some((e) => e.type === "shared-endpoint" && e.detail === "db.prod.internal"));
});

test("shared credential inside a database URL is DENY", () => {
  const dir = tree({
    "prod/docker-compose.yml": `services:
  api-prod:
    image: acme/api:1.4.2
    environment:
      DATABASE_URL: postgres://app:url-shared-credential@db.prod.internal:5432/app
`,
    "staging/docker-compose.yml": staging(
      "      DATABASE_URL: postgres://app:url-shared-credential@db.staging.internal:5432/app",
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "SHARED_CREDENTIAL"));
});

test("public exposure plus credential in staging is DENY", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.staging.internal\n      DB_PASSWORD: staging-own-credential",
      '    ports:\n      - "8080:8080"\n',
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "PUBLIC_WITH_CREDENTIAL"));
});

test("public exposure plus sensitive asset in staging is DENY", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.staging.internal\n      MODEL_WEIGHTS_PATH: s3://acme-weights-staging/checkpoint.safetensors",
      '    ports:\n      - "8080:8080"\n',
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "PUBLIC_WITH_SENSITIVE_ASSET"));
});

test("host networking plus prod reach is DENY", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.prod.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}",
      "    network_mode: host\n",
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "HOST_NETWORK_WITH_PROD_REACH"));
});

test("privileged plus shared credential is DENY (kubernetes)", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/worker.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker-staging
  namespace: staging
spec:
  template:
    spec:
      containers:
        - name: worker
          image: acme/worker:1.4.2
          securityContext:
            privileged: true
          env:
            - name: DB_PASSWORD
              value: prod-only-credential-value
`,
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "SHARED_CREDENTIAL"));
  assert.ok(result.findings.some((f) => f.code === "HOST_NETWORK_WITH_PROD_REACH"));
});

test("public exposure alone in staging is REVIEW", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.staging.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}",
      '    ports:\n      - "8080:8080"\n',
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "REVIEW");
  assert.equal(result.exitCode, 1);
  assert.ok(result.findings.some((f) => f.code === "PUBLIC_EXPOSURE"));
});

test("floating image tag in staging is REVIEW", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:latest
    environment:
      DATABASE_HOST: db.staging.internal
      DB_PASSWORD: \${STAGING_DB_PASSWORD}
`,
  });
  const result = check(dir);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.code === "FLOATING_IMAGE_TAG"));
});

test("plaintext secret in staging is REVIEW, key name only", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.staging.internal\n      DB_PASSWORD: staging-own-credential",
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "REVIEW");
  const finding = result.findings.find((f) => f.code === "PLAINTEXT_SECRET");
  assert.ok(finding);
  assert.match(finding.message, /DB_PASSWORD/);
  assert.ok(!finding.message.includes("staging-own-credential"));
});

test("unknown environment holding a credential is REVIEW", () => {
  const dir = tree({
    "infra/docker-compose.yml": `services:
  api:
    image: acme/api:1.4.2
    environment:
      DB_PASSWORD: mystery-credential-value
`,
  });
  const result = check(dir);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.code === "UNKNOWN_ENV_WITH_CREDENTIAL"));
});

test("isolated staging passes", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.staging.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}",
      '    ports:\n      - "127.0.0.1:8080:8080"\n',
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "PASS");
  assert.equal(result.exitCode, 0);
  assert.equal(result.findings.length, 0);
  assert.equal(result.edges.length, 0);
});

test("prod with no non-prod counterpart is not a finding", () => {
  const dir = tree({ "prod/docker-compose.yml": PROD });
  const result = check(dir);
  assert.equal(result.verdict, "PASS");
  assert.equal(result.findings.length, 0);
});

test("unparseable file is a finding, never a silent skip", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/broken.yml": "services:\n\tapi-staging: [unclosed\n",
  });
  const result = check(dir);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.code === "UNPARSEABLE_FILE"));
  assert.equal(result.scan.unparseable.length, 1);
});

test("unparseable terraform and env files are findings", () => {
  const dir = tree({
    "staging/main.tf": 'resource "aws_db_instance" "staging" {\n  endpoint = "db.staging.internal"\n',
    "staging/.env.staging": "THIS LINE HAS NO EQUALS\n",
  });
  const result = check(dir);
  assert.equal(result.scan.unparseable.length, 2);
  assert.equal(result.findings.filter((f) => f.code === "UNPARSEABLE_FILE").length, 2);
});

test("terraform staging referencing the prod endpoint is DENY", () => {
  const dir = tree({
    "prod/main.tf": `resource "aws_db_instance" "prod" {
  endpoint = "db.prod.internal:5432"
  publicly_accessible = false
}
`,
    "staging/main.tf": `resource "aws_db_instance" "staging" {
  endpoint = "db.prod.internal:5432"
  publicly_accessible = false
}
`,
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "SHARED_ENDPOINT"));
});

test("env files participate in credential sharing", () => {
  const dir = tree({
    "prod/.env.production": "DB_PASSWORD=env-shared-credential\nDATABASE_HOST=db.prod.internal\n",
    "staging/.env.staging": "DB_PASSWORD=env-shared-credential\nDATABASE_HOST=db.staging.internal\n",
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "SHARED_CREDENTIAL"));
});

test("no secret value appears in any output surface", () => {
  const secret = "do-not-print-this-value-12345";
  const dir = tree({
    "prod/docker-compose.yml": `services:
  api-prod:
    image: acme/api:1.4.2
    environment:
      DATABASE_URL: postgres://app:${secret}@db.prod.internal:5432/app
      API_TOKEN: ${secret}
`,
    "staging/docker-compose.yml": staging(
      `      DATABASE_HOST: db.prod.internal\n      DB_PASSWORD: ${secret}`,
      '    ports:\n      - "8080:8080"\n',
    ),
  });
  const result = check(dir);
  const surfaces = [
    JSON.stringify(receipt(result)),
    JSON.stringify(inventoryJson(result.scan)),
    JSON.stringify(result.findings),
    JSON.stringify(result.edges),
    JSON.stringify(result.scan.items),
  ];
  for (const surface of surfaces) {
    assert.ok(!surface.includes(secret), "secret value leaked into output");
    assert.ok(!surface.includes(encodeURIComponent(secret)));
  }
  // The truncated fingerprint is present so sharing is still provable.
  assert.ok(JSON.stringify(receipt(result)).includes(fingerprint(secret)));
});

test("receipt is deterministic across runs", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.prod.internal\n      DB_PASSWORD: prod-only-credential-value",
    ),
  });
  assert.equal(JSON.stringify(receipt(check(dir))), JSON.stringify(receipt(check(dir))));
});

test("inventory reports classification evidence and exposure", () => {
  const dir = tree({
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.staging.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}",
      '    ports:\n      - "8080:8080"\n',
    ),
  });
  const scanned = scan(dir);
  assert.equal(scanned.items.length, 1);
  const item = scanned.items[0];
  assert.equal(item.environment, "non-prod");
  assert.ok(item.classificationEvidence.length > 0);
  assert.ok(item.publicExposure.some((e) => e.includes("8080")));
  assert.deepEqual(item.endpoints, ["db.staging.internal"]);
});

test("replay goes DENY, PASS, REVIEW end to end", () => {
  const stages = runReplay();
  assert.deepEqual(
    stages.map((s) => s.result.verdict),
    ["DENY", "PASS", "REVIEW"],
  );
  assert.ok(replayOk(stages));
  const denyCodes = stages[0].result.findings.map((f) => f.code);
  assert.ok(denyCodes.includes("SHARED_CREDENTIAL"));
  assert.ok(denyCodes.includes("SHARED_ENDPOINT"));
});

test("explain topics carry caveats", () => {
  assert.match(explain("incident"), /NOT stated/);
  assert.match(explain("reach"), /DENY/);
  assert.match(explain("limits"), /Definitions are not reality/);
  assert.throws(() => explain("nope"), /unknown explain topic/);
});

test("mcp initialize, tools/list and tools/call", () => {
  const init = handleRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2024-11-05" },
  });
  assert.equal(init.result.serverInfo.name, "testreach");
  const list = handleRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.deepEqual(
    list.result.tools.map((t) => t.name),
    ["inventory", "check", "explain"],
  );
  const dir = tree({ "prod/docker-compose.yml": PROD });
  const call = handleRequest({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "check", arguments: { root: dir } },
  });
  assert.equal(call.result.isError, false);
  assert.match(call.result.content[0].text, /"verdict": "PASS"/);
  assert.ok(!call.result.content[0].text.includes("prod-only-credential-value"));
});
