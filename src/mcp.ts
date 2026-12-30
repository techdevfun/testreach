// Stdio MCP server: inventory, check and explain are read-only and
// offline. No tool returns a secret value; credentials appear only as
// key names with truncated SHA-256 fingerprints.

import * as readline from "node:readline";
import { check, inventoryJson, receipt, scan, VERSION } from "./core.js";
import { explain } from "./explain.js";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: number | string | null;
  method?: string;
  params?: Record<string, unknown>;
}

const TOOLS = [
  {
    name: "inventory",
    description:
      "Scan a tree of docker-compose, Kubernetes, Terraform and .env definitions and report environments, services, endpoints, public exposure and classification evidence. Offline, read-only, never returns secret values.",
    inputSchema: {
      type: "object",
      properties: {
        root: { type: "string", description: "Tree root to scan" },
      },
      required: ["root"],
    },
  },
  {
    name: "check",
    description:
      "Judge cross-environment reachability: can a non-prod item reach prod through a shared credential fingerprint, a shared endpoint host, public exposure with credentials or sensitive assets, or host networking with a prod edge? Returns PASS, REVIEW or DENY with findings, graph edges and a receipt. Offline, read-only.",
    inputSchema: {
      type: "object",
      properties: {
        root: { type: "string", description: "Tree root to scan" },
      },
      required: ["root"],
    },
  },
  {
    name: "explain",
    description:
      "Background with sources and caveats: the December 2026 testing-environment disclosure, how reachability is judged, or the honest limits.",
    inputSchema: {
      type: "object",
      properties: {
        topic: { type: "string", enum: ["incident", "reach", "limits"] },
      },
    },
  },
];

function str(args: Record<string, unknown>, key: string): string | undefined {
  const value = args[key];
  return typeof value === "string" && value ? value : undefined;
}

export function callTool(name: string, args: Record<string, unknown>): unknown {
  if (name === "inventory") {
    const root = str(args, "root");
    if (!root) throw new Error("inventory requires a root argument");
    return inventoryJson(scan(root));
  }
  if (name === "check") {
    const root = str(args, "root");
    if (!root) throw new Error("check requires a root argument");
    return receipt(check(root));
  }
  if (name === "explain") {
    return { text: explain(str(args, "topic")) };
  }
  throw new Error(`unknown tool "${name}"`);
}

export function handleRequest(req: JsonRpcRequest): Record<string, unknown> | null {
  const id = req.id ?? null;
  const reply = (result: unknown) => ({ jsonrpc: "2.0", id, result });
  const fail = (code: number, message: string) => ({
    jsonrpc: "2.0",
    id,
    error: { code, message },
  });
  switch (req.method) {
    case "initialize": {
      const params = (req.params ?? {}) as Record<string, unknown>;
      return reply({
        protocolVersion:
          typeof params["protocolVersion"] === "string"
            ? params["protocolVersion"]
            : "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "testreach", version: VERSION },
      });
    }
    case "notifications/initialized":
    case "notifications/cancelled":
      return null;
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: TOOLS });
    case "tools/call": {
      const params = (req.params ?? {}) as Record<string, unknown>;
      const name = typeof params["name"] === "string" ? params["name"] : "";
      const args = (params["arguments"] ?? {}) as Record<string, unknown>;
      try {
        const result = callTool(name, args);
        return reply({
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          isError: false,
        });
      } catch (err) {
        return reply({
          content: [
            { type: "text", text: err instanceof Error ? err.message : String(err) },
          ],
          isError: true,
        });
      }
    }
    default:
      return fail(-32601, `method not found: ${req.method ?? "(none)"}`);
  }
}

export function serveMcp(): void {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "parse error" },
        }) + "\n",
      );
      return;
    }
    const response = handleRequest(req);
    if (response) process.stdout.write(JSON.stringify(response) + "\n");
  });
}
