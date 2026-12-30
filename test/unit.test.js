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

// --- Gap-fill regression tests: independent council probes 2026-12-30 ---

test("classify: non-prod spellings, extra non-prod tokens, prod2 and prd", () => {
  assert.equal(classify("non-prod/docker-compose.yml api-non-prod", []).environment, "non-prod");
  assert.equal(classify("nonprod/docker-compose.yml api", []).environment, "non-prod");
  assert.equal(classify("preprod/docker-compose.yml api", []).environment, "non-prod");
  assert.equal(classify("pre-prod/docker-compose.yml api", []).environment, "non-prod");
  for (const token of ["uat", "sit", "integration", "demo", "beta", "canary"]) {
    assert.equal(
      classify(`${token}/docker-compose.yml api-${token}`, []).environment,
      "non-prod",
      token,
    );
  }
  assert.equal(classify("prod2/docker-compose.yml api-prod2", []).environment, "prod");
  assert.equal(classify("prd/docker-compose.yml api-prd", []).environment, "prod");
  assert.equal(
    classify("k8s/worker.yaml Deployment/worker", ["environment label: non-prod"]).environment,
    "non-prod",
  );
});

test("P01: non-prod environment sharing the prod endpoint is DENY, not prod", () => {
  const dir = tree({
    "prod/docker-compose.yml": PROD,
    "non-prod/docker-compose.yml": `services:
  api-non-prod:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      DB_PASSWORD: \${NONPROD_DB_PASSWORD}
`,
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.equal(result.counts.nonProd, 1);
  assert.ok(result.findings.some((f) => f.code === "SHARED_ENDPOINT"));
});

test("P02/P03: preprod and uat sharing the prod endpoint are DENY", () => {
  for (const env of ["preprod", "uat"]) {
    const dir = tree({
      "prod/docker-compose.yml": PROD,
      [`${env}/docker-compose.yml`]: `services:
  api-${env}:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      DB_PASSWORD: \${ENV_DB_PASSWORD}
`,
    });
    const result = check(dir);
    assert.equal(result.verdict, "DENY", env);
    assert.ok(result.findings.some((f) => f.code === "SHARED_ENDPOINT"), env);
  }
});

test("P27: prod2 is prod, so staging sharing its endpoint is DENY", () => {
  const dir = tree({
    "prod2/docker-compose.yml": `services:
  api-prod2:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      DB_PASSWORD: prod2-only-credential
`,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.prod.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}",
    ),
  });
  const result = check(dir);
  assert.equal(result.verdict, "DENY");
  assert.equal(result.counts.prod, 1);
});

test("P04: conflicting tokens are REVIEW alone and DENY with a prod edge", () => {
  const worker = (host) => `apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker-staging
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: worker
          image: acme/worker:1.4.2
          env:
            - name: DATABASE_HOST
              value: ${host}
`;
  const alone = check(tree({ "k8s/worker.yaml": worker("db.staging.internal") }));
  assert.equal(alone.verdict, "REVIEW");
  assert.ok(alone.findings.some((f) => f.code === "UNKNOWN_ENV_CONFLICT"));

  const reaching = check(
    tree({ "prod/docker-compose.yml": PROD, "k8s/worker.yaml": worker("db.prod.internal") }),
  );
  assert.equal(reaching.verdict, "DENY");
  assert.ok(reaching.findings.some((f) => f.code === "SHARED_ENDPOINT"));
  assert.ok(reaching.findings.some((f) => f.code === "UNKNOWN_ENV_CONFLICT"));
});

test("unknown sharing endpoint or credential with prod is DENY", () => {
  const byEndpoint = check(
    tree({
      "prod/docker-compose.yml": PROD,
      "infra/docker-compose.yml": `services:
  api:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      DB_PASSWORD: \${API_DB_PASSWORD}
`,
    }),
  );
  assert.equal(byEndpoint.verdict, "DENY");
  const finding = byEndpoint.findings.find((f) => f.code === "SHARED_ENDPOINT");
  assert.ok(finding);
  assert.match(finding.message, /unknown-environment/);

  const byCredential = check(
    tree({
      "prod/docker-compose.yml": PROD,
      "infra/docker-compose.yml": `services:
  api:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.other.internal
      DB_PASSWORD: prod-only-credential-value
`,
    }),
  );
  assert.equal(byCredential.verdict, "DENY");
  assert.ok(byCredential.findings.some((f) => f.code === "SHARED_CREDENTIAL"));
});

test("Q02: unknown or preprod public plus sensitive asset is DENY", () => {
  for (const dirName of ["infra", "preprod"]) {
    const dir = tree({
      [`${dirName}/docker-compose.yml`]: `services:
  api:
    image: acme/api:1.4.2
    ports:
      - "8080:8080"
    environment:
      DATABASE_HOST: db.other.internal
      MODEL_WEIGHTS_PATH: s3://acme-weights/checkpoint.safetensors
`,
    });
    const result = check(dir);
    assert.equal(result.verdict, "DENY", dirName);
    assert.ok(
      result.findings.some((f) => f.code === "PUBLIC_WITH_SENSITIVE_ASSET"),
      dirName,
    );
  }
});

test("unknown public alone and unknown host networking are REVIEW", () => {
  const dir = tree({
    "infra/docker-compose.yml": `services:
  api:
    image: acme/api:1.4.2
    network_mode: host
    ports:
      - "8080:8080"
    environment:
      DATABASE_HOST: db.other.internal
`,
  });
  const result = check(dir);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.code === "PUBLIC_EXPOSURE"));
  assert.ok(result.findings.some((f) => f.code === "HOST_NETWORK"));
});

test("P05: ingress list form '- host:' is public exposure", () => {
  const ingress = (extra) => `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-staging
  namespace: staging
${extra}spec:
  rules:
    - host: staging.acme.example.net
      http:
        paths:
          - path: /
`;
  const sensitive = check(
    tree({
      "staging/ingress.yaml": ingress(
        "  annotations:\n    model-weights-path: s3://acme-weights-staging/checkpoint.safetensors\n",
      ),
    }),
  );
  assert.equal(sensitive.verdict, "DENY");
  assert.ok(sensitive.findings.some((f) => f.code === "PUBLIC_WITH_SENSITIVE_ASSET"));

  const plain = check(tree({ "staging/ingress.yaml": ingress("") }));
  assert.equal(plain.verdict, "REVIEW");
  assert.ok(
    plain.findings.some(
      (f) => f.code === "PUBLIC_EXPOSURE" && f.message.includes("ingress host"),
    ),
  );
});

test("P07: export KEY=value in env files and compose env lists is read", () => {
  const envDir = tree({
    "prod/.env.production": "DB_PASSWORD=export-shared-credential\nDATABASE_HOST=db.prod.internal\n",
    "staging/.env.staging":
      "export DB_PASSWORD=export-shared-credential\nexport DATABASE_HOST=db.staging.internal\n",
  });
  const envResult = check(envDir);
  assert.equal(envResult.verdict, "DENY");
  assert.ok(envResult.findings.some((f) => f.code === "SHARED_CREDENTIAL"));

  const composeDir = tree({
    "prod/docker-compose.yml": PROD,
    "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:1.4.2
    environment:
      - export DB_PASSWORD=prod-only-credential-value
      - DATABASE_HOST=db.staging.internal
`,
  });
  assert.equal(check(composeDir).verdict, "DENY");
});

test("P13: DB_PASS and MYSQL_PWD are credentials, DB_PASSAGE is not", () => {
  for (const key of ["DB_PASS", "MYSQL_PWD"]) {
    const dir = tree({
      "prod/docker-compose.yml": `services:
  api-prod:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      ${key}: token-shared-credential
`,
      "staging/docker-compose.yml": staging(
        `      DATABASE_HOST: db.staging.internal\n      ${key}: token-shared-credential`,
      ),
    });
    const result = check(dir);
    assert.equal(result.verdict, "DENY", key);
    assert.ok(result.findings.some((f) => f.code === "SHARED_CREDENTIAL"), key);
  }

  const passage = tree({
    "prod/docker-compose.yml": `services:
  api-prod:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.prod.internal
      DB_PASSAGE: same-non-secret-text
`,
    "staging/docker-compose.yml": staging(
      "      DATABASE_HOST: db.staging.internal\n      DB_PASSAGE: same-non-secret-text",
    ),
  });
  assert.equal(check(passage).verdict, "PASS");
});

test("P10/P11/P12: single-label, trailing-dot and underscore hostnames match", () => {
  const cases = [
    ["db-prod", "db-prod"],
    ["db.prod.internal", "db.prod.internal."],
    ["db_prod.internal", "db_prod.internal"],
  ];
  for (const [prodHost, stagingHost] of cases) {
    const dir = tree({
      "prod/docker-compose.yml": `services:
  api-prod:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: ${prodHost}
      DB_PASSWORD: \${PROD_DB_PASSWORD}
`,
      "staging/docker-compose.yml": staging(
        `      DATABASE_HOST: ${stagingHost}\n      DB_PASSWORD: \${STAGING_DB_PASSWORD}`,
      ),
    });
    const result = check(dir);
    assert.equal(result.verdict, "DENY", `${prodHost} vs ${stagingHost}`);
    assert.ok(result.findings.some((f) => f.code === "SHARED_ENDPOINT"));
  }
});

test("P16: empty tree is REVIEW with exit 1, never PASS", () => {
  for (const files of [{}, { "README.md": "# nothing to scan\n" }]) {
    const result = check(tree(files));
    assert.equal(result.verdict, "REVIEW");
    assert.equal(result.exitCode, 1);
    assert.ok(result.findings.some((f) => f.code === "EMPTY_TREE"));
  }
});

test("Q01: block scalars read the body, never fingerprint the header", () => {
  const compose = (name, header, secret) => `services:
  ${name}:
    image: acme/api:1.4.2
    environment:
      DATABASE_HOST: db.${name.includes("prod") ? "prod" : "staging"}.internal
      DB_PASSWORD: ${header}
        ${secret}
`;
  const different = check(
    tree({
      "prod/docker-compose.yml": compose("api-prod", "|", "prod-block-secret-value"),
      "staging/docker-compose.yml": compose("api-staging", ">", "staging-block-secret-value"),
    }),
  );
  assert.equal(different.verdict, "REVIEW");
  assert.ok(!different.findings.some((f) => f.code === "SHARED_CREDENTIAL"));
  assert.ok(different.findings.some((f) => f.code === "PLAINTEXT_SECRET"));

  const same = check(
    tree({
      "prod/docker-compose.yml": compose("api-prod", "|", "shared-block-secret-value"),
      "staging/docker-compose.yml": compose("api-staging", "|-", "shared-block-secret-value"),
    }),
  );
  assert.equal(same.verdict, "DENY");
  assert.ok(same.findings.some((f) => f.code === "SHARED_CREDENTIAL"));

  const empty = check(
    tree({
      "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:1.4.2
    environment:
      DB_PASSWORD: |
      DATABASE_HOST: db.staging.internal
`,
    }),
  );
  assert.equal(empty.verdict, "REVIEW");
  assert.ok(empty.findings.some((f) => f.code === "UNSUPPORTED_CONSTRUCT"));
  for (const item of empty.scan.items) {
    for (const cred of item.credentials) {
      assert.notEqual(cred.fingerprint, fingerprint("|"));
    }
  }
});

test("P09: flow mapping and flow sequence environment are parsed", () => {
  const mapping = check(
    tree({
      "prod/docker-compose.yml": PROD,
      "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:1.4.2
    environment: {DATABASE_HOST: db.prod.internal, DB_PASSWORD: \${STAGING_DB_PASSWORD}}
`,
    }),
  );
  assert.equal(mapping.verdict, "DENY");
  assert.ok(mapping.findings.some((f) => f.code === "SHARED_ENDPOINT"));

  const sequence = check(
    tree({
      "prod/docker-compose.yml": PROD,
      "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:1.4.2
    environment: ["DATABASE_HOST=db.prod.internal", "DB_PASSWORD=\${STAGING_DB_PASSWORD}"]
`,
    }),
  );
  assert.equal(sequence.verdict, "DENY");
});

test("P24: single compose port is public exposure", () => {
  const sensitive = check(
    tree({
      "staging/docker-compose.yml": staging(
        "      DATABASE_HOST: db.staging.internal\n      MODEL_WEIGHTS_PATH: s3://acme-weights-staging/checkpoint.safetensors",
        '    ports:\n      - "8080"\n',
      ),
    }),
  );
  assert.equal(sensitive.verdict, "DENY");
  assert.ok(sensitive.findings.some((f) => f.code === "PUBLIC_WITH_SENSITIVE_ASSET"));

  const plain = check(
    tree({
      "staging/docker-compose.yml": staging(
        "      DATABASE_HOST: db.staging.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}",
        "    ports: [8080]\n",
      ),
    }),
  );
  assert.equal(plain.verdict, "REVIEW");
  assert.ok(plain.findings.some((f) => f.code === "PUBLIC_EXPOSURE"));
});

test("kubernetes containerPort is not public exposure", () => {
  const dir = tree({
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
          ports:
            - containerPort: 8080
          env:
            - name: DATABASE_HOST
              value: db.staging.internal
`,
  });
  assert.equal(check(dir).verdict, "PASS");
});

test("P17: symlinked staging tree is REVIEW, never a silent skip", () => {
  const dir = tree({ "prod/docker-compose.yml": PROD });
  const realStaging = fs.mkdtempSync(path.join(os.tmpdir(), "testreach-real-staging-"));
  fs.writeFileSync(
    path.join(realStaging, "docker-compose.yml"),
    staging("      DATABASE_HOST: db.prod.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}"),
  );
  fs.symlinkSync(realStaging, path.join(dir, "staging"), "dir");
  const result = check(dir);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(
    result.findings.some(
      (f) => f.code === "UNSUPPORTED_CONSTRUCT" && f.message.includes("symlink"),
    ),
  );
  assert.equal(result.scan.unsupported.length, 1);
});

test("P08/P28: *.env and *.tfvars files are scanned, not skipped", () => {
  const envDir = tree({
    "prod/.env.production": "DB_PASSWORD=env-file-shared-credential\nDATABASE_HOST=db.prod.internal\n",
    "staging/staging.env":
      "DB_PASSWORD=env-file-shared-credential\nDATABASE_HOST=db.staging.internal\n",
  });
  assert.equal(check(envDir).verdict, "DENY");

  const tfvarsDir = tree({
    "prod/prod.tfvars": 'endpoint = "db.prod.internal"\ndb_password = "tfvars-shared-credential"\n',
    "staging/staging.tfvars":
      'endpoint = "db.staging.internal"\ndb_password = "tfvars-shared-credential"\n',
  });
  const tfvars = check(tfvarsDir);
  assert.equal(tfvars.verdict, "DENY");
  assert.ok(tfvars.findings.some((f) => f.code === "SHARED_CREDENTIAL"));
});

test("Q03: anchored host value is read; merge keys and aliases are REVIEW", () => {
  const anchored = check(
    tree({
      "prod/docker-compose.yml": PROD,
      "staging/docker-compose.yml": staging(
        "      DATABASE_HOST: &dbhost db.prod.internal\n      DB_PASSWORD: ${STAGING_DB_PASSWORD}",
      ),
    }),
  );
  assert.equal(anchored.verdict, "DENY");

  const unsupported = check(
    tree({
      "staging/docker-compose.yml": `services:
  api-staging:
    image: acme/api:1.4.2
    <<: *base
    environment:
      DATABASE_HOST: db.staging.internal
      DB_PASSWORD: *prodsecret
`,
    }),
  );
  assert.equal(unsupported.verdict, "REVIEW");
  assert.ok(
    unsupported.findings.some(
      (f) => f.code === "UNSUPPORTED_CONSTRUCT" && f.message.includes("merge key"),
    ),
  );
  assert.ok(
    unsupported.findings.some(
      (f) => f.code === "UNSUPPORTED_CONSTRUCT" && f.message.includes("alias"),
    ),
  );
});
