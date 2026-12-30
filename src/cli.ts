#!/usr/bin/env node
// testreach CLI. Exit codes for check: PASS 0, REVIEW 1, DENY 2.
// Usage errors exit 64 so CI can tell them apart from a verdict.

import * as fs from "node:fs";
import {
  check,
  inventoryJson,
  receipt,
  scan,
  VERSION,
  type CheckResult,
} from "./core.js";
import { explain } from "./explain.js";
import { serveMcp } from "./mcp.js";
import { formatReplay, replayOk, runReplay } from "./replay.js";

const HELP = `testreach ${VERSION} - can your staging or test environment reach prod?
Builds the cross-environment reachability graph from the compose,
Kubernetes, Terraform and .env definitions already in your repo.

Usage:
  testreach inventory --root <dir> [--json]
  testreach check --root <dir> [--json] [--out <receipt.json>]
  testreach replay
  testreach explain [incident|reach|limits]
  testreach mcp

check verdicts: PASS (exit 0), REVIEW (exit 1), DENY (exit 2).
Offline and deterministic. Scanned code is never executed. Credential
values are fingerprinted (truncated SHA-256) and never printed.
`;

interface Flags {
  values: Record<string, string>;
  bools: Set<string>;
  positional: string[];
}

function parseFlags(args: string[]): Flags {
  const values: Record<string, string> = {};
  const bools = new Set<string>();
  const positional: string[] = [];
  const valueFlags = new Set(["root", "out"]);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
      if (eq >= 0) {
        values[name] = arg.slice(eq + 1);
      } else if (valueFlags.has(name)) {
        const next = args[i + 1];
        if (!next || next.startsWith("--")) throw new Error(`--${name} needs a value`);
        values[name] = next;
        i++;
      } else {
        bools.add(name);
      }
    } else {
      positional.push(arg);
    }
  }
  return { values, bools, positional };
}

function need(flags: Flags, name: string, command: string): string {
  const value = flags.values[name];
  if (!value) throw new Error(`${command} requires --${name} <value>`);
  return value;
}

function printCheck(result: CheckResult): void {
  console.log(
    `testreach check: ${result.verdict} ` +
      `(${result.counts.items} items: ${result.counts.prod} prod, ` +
      `${result.counts.nonProd} non-prod, ${result.counts.unknown} unknown; ` +
      `${result.counts.deny} deny, ${result.counts.review} review, ` +
      `${result.counts.edges} prod edges)`,
  );
  for (const finding of result.findings) {
    const tag = finding.severity === "deny" ? "DENY  " : "REVIEW";
    console.log(`  [${tag}] ${finding.item}: ${finding.message}`);
  }
  if (result.verdict === "PASS") {
    console.log("  no reachability edge found in the scanned definitions");
  }
}

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h" || command === "help") {
    console.log(HELP);
    return 0;
  }
  if (command === "--version" || command === "-v" || command === "version") {
    console.log(VERSION);
    return 0;
  }
  const flags = parseFlags(rest);

  if (command === "inventory") {
    const root = need(flags, "root", command);
    const scanned = scan(root);
    if (flags.bools.has("json")) {
      console.log(JSON.stringify(inventoryJson(scanned), null, 2));
      return 0;
    }
    console.log(
      `testreach inventory of ${root} (${scanned.filesScanned} files, ${scanned.items.length} items)`,
    );
    for (const item of scanned.items) {
      const exposure = item.publicExposure.length
        ? ` public=[${item.publicExposure.join("; ")}]`
        : "";
      const creds = item.credentials.length
        ? ` credentials=[${item.credentials.map((c) => `${c.key} ${c.fingerprint}`).join(", ")}]`
        : "";
      const endpoints = item.endpoints.length ? ` endpoints=[${item.endpoints.join(", ")}]` : "";
      console.log(
        `  ${item.environment.padEnd(8)} ${item.id} (${item.kind})${endpoints}${exposure}${creds}`,
      );
      console.log(`           classified by: ${item.classificationEvidence.join("; ")}`);
    }
    for (const bad of scanned.unparseable) {
      console.log(`  unparseable ${bad.file}: ${bad.reason}`);
    }
    for (const bad of scanned.unsupported) {
      console.log(`  unsupported ${bad.file}: ${bad.reason}`);
    }
    if (scanned.items.length === 0) {
      console.log(
        "  no definition items found; check that --root points at the definitions tree",
      );
    }
    return 0;
  }

  if (command === "check") {
    const root = need(flags, "root", command);
    const result = check(root);
    const out = flags.values["out"];
    if (out) {
      fs.writeFileSync(out, JSON.stringify(receipt(result), null, 2) + "\n");
    }
    if (flags.bools.has("json")) {
      console.log(JSON.stringify(receipt(result), null, 2));
    } else {
      printCheck(result);
      if (out) console.log(`  receipt written to ${out}`);
    }
    return result.exitCode;
  }

  if (command === "replay") {
    const stages = runReplay();
    console.log(formatReplay(stages));
    return replayOk(stages) ? 0 : 1;
  }

  if (command === "explain") {
    console.log(explain(flags.positional[0]));
    return 0;
  }

  if (command === "mcp") {
    serveMcp();
    return 0;
  }

  throw new Error(`unknown command "${command}"; run testreach --help`);
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (err) {
  console.error(`testreach: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 64;
}
