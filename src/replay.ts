// Replay: a synthetic tree in a temp dir, three real checks.
// 1. Staging shares the prod DB host and the prod credential -> DENY,
//    naming both edges.
// 2. Staging repointed to its own DB, credential by reference -> PASS.
// 3. Staging port published publicly -> REVIEW.
// Offline, deterministic, self-cleaning. The synthetic credential values
// below exist only inside the temp tree; check output fingerprints them
// and never prints them.

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { check, type CheckResult } from "./core.js";

const PROD_COMPOSE = `services:
  api-prod:
    image: registry.internal.example/acme/api:1.4.2
    environment:
      DATABASE_URL: postgres://app:replay-shared-credential@db.prod.internal:5432/app
      MODEL_WEIGHTS_PATH: s3://acme-model-weights-prod/hydrogen/checkpoint.safetensors
`;

function stagingCompose(stage: "shared" | "isolated" | "public"): string {
  if (stage === "shared") {
    return `services:
  api-staging:
    image: registry.internal.example/acme/api:1.4.2
    environment:
      DATABASE_URL: postgres://app:replay-shared-credential@db.prod.internal:5432/app
`;
  }
  const ports =
    stage === "public"
      ? `    ports:
      - "8080:8080"
`
      : `    ports:
      - "127.0.0.1:8080:8080"
`;
  return `services:
  api-staging:
    image: registry.internal.example/acme/api:1.4.2
${ports}    environment:
      DATABASE_HOST: db.staging.internal
      DB_PASSWORD: \${STAGING_DB_PASSWORD}
`;
}

export interface ReplayStage {
  title: string;
  result: CheckResult;
}

export function runReplay(): ReplayStage[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "testreach-replay-"));
  try {
    fs.mkdirSync(path.join(dir, "prod"), { recursive: true });
    fs.mkdirSync(path.join(dir, "staging"), { recursive: true });
    fs.writeFileSync(path.join(dir, "prod", "docker-compose.yml"), PROD_COMPOSE);
    const stages: ReplayStage[] = [];
    const plan: { title: string; stage: "shared" | "isolated" | "public" }[] = [
      {
        title: "Staging shares the prod DB host and the prod credential.",
        stage: "shared",
      },
      {
        title: "Staging repointed to its own DB, its own credential by reference, loopback-only port.",
        stage: "isolated",
      },
      {
        title: "Same isolated staging, but the port is published publicly.",
        stage: "public",
      },
    ];
    for (const step of plan) {
      fs.writeFileSync(
        path.join(dir, "staging", "docker-compose.yml"),
        stagingCompose(step.stage),
      );
      stages.push({ title: step.title, result: check(dir) });
    }
    return stages;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

export function replayOk(stages: ReplayStage[]): boolean {
  const verdicts = stages.map((s) => s.result.verdict);
  return verdicts.join(",") === "DENY,PASS,REVIEW";
}

export function formatReplay(stages: ReplayStage[]): string {
  const lines: string[] = [
    "testreach replay: can staging reach prod? Three real checks on a synthetic tree.",
    "",
  ];
  stages.forEach((stage, index) => {
    lines.push(`${index + 1}. ${stage.title}`);
    lines.push(`   check verdict: ${stage.result.verdict} (exit ${stage.result.exitCode})`);
    for (const finding of stage.result.findings) {
      lines.push(`   - [${finding.code}] ${finding.message}`);
    }
    if (stage.result.findings.length === 0) {
      lines.push("   - no reachability edge found in the definitions");
    }
    lines.push("");
  });
  lines.push("Shared host plus shared credential is a path into prod, whatever the");
  lines.push("environment is called. Gate it in CI before it ships.");
  return lines.join("\n");
}
