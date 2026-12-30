// testreach core: build a cross-environment reachability graph from the
// definitions already in a repo (docker-compose YAML, Kubernetes YAML,
// Terraform .tf subset, .env files) and judge whether non-prod items can
// reach prod through shared credentials, shared endpoints, public
// exposure, or host networking.
//
// Safety properties:
// - Offline and deterministic. Scanned code is never executed.
// - Credential values are SHA-256 fingerprinted and truncated at
//   extraction time. The raw value is never stored on an item, printed,
//   logged, or written to a receipt. Only the key name and the truncated
//   fingerprint survive.
// - Unparseable files are findings, never silent skips.

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

export const VERSION = "0.1.0";

export type EnvClass = "prod" | "non-prod" | "unknown";
export type Verdict = "PASS" | "REVIEW" | "DENY";
export type Severity = "deny" | "review";

export interface CredentialRef {
  key: string;
  fingerprint: string; // truncated, e.g. "sha256:1a2b3c4d5e6f"
  plaintext: boolean;
}

export interface Item {
  id: string; // "<file>#<name>"
  name: string;
  kind: string; // compose-service | kubernetes | terraform | env-file | yaml
  file: string; // path relative to root, posix separators
  environment: EnvClass;
  classificationEvidence: string[];
  endpoints: string[];
  credentials: CredentialRef[];
  publicExposure: string[]; // human-readable exposure facts, no secrets
  hostNetwork: boolean;
  privileged: boolean;
  sensitiveAssets: string[]; // hint labels only, never values
  images: string[];
  floatingImages: string[];
  parseIssues: string[]; // unsupported constructs, never silent skips
}

export interface Finding {
  severity: Severity;
  code: string;
  item: string;
  file: string;
  message: string;
  relatedItem?: string;
}

export interface Edge {
  type: "shared-credential" | "shared-endpoint";
  from: string; // non-prod item id
  to: string; // prod item id
  detail: string; // key + truncated fingerprint, or endpoint host
}

export interface ScanResult {
  root: string;
  items: Item[];
  unparseable: { file: string; reason: string }[];
  unsupported: { file: string; reason: string }[];
  filesScanned: number;
}

export interface CheckResult {
  verdict: Verdict;
  exitCode: number;
  findings: Finding[];
  edges: Edge[];
  itemVerdicts: { item: string; environment: EnvClass; verdict: Verdict }[];
  counts: {
    items: number;
    prod: number;
    nonProd: number;
    unknown: number;
    filesScanned: number;
    deny: number;
    review: number;
    findings: number;
    edges: number;
  };
  scan: ScanResult;
}

const PROD_TOKENS = new Set(["prod", "production", "live", "prd"]);
const NONPROD_TOKENS = new Set([
  "test",
  "testing",
  "staging",
  "stage",
  "dev",
  "qa",
  "sandbox",
  "preview",
  "nonprod",
  "preprod",
  "uat",
  "sit",
  "int",
  "integration",
  "demo",
  "beta",
  "canary",
]);

// Numbered variants count too: prod2 / prd1 are prod, nonprod2 is not.
function tokenClass(token: string): EnvClass | null {
  if (NONPROD_TOKENS.has(token) || /^(nonprod|preprod)\d*$/.test(token)) {
    return "non-prod";
  }
  if (PROD_TOKENS.has(token) || /^(prod|production|prd)\d+$/.test(token)) {
    return "prod";
  }
  return null;
}

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  ".terraform",
  "vendor",
  "__pycache__",
]);

// Hosts that appear in definitions for documentation, registries or
// schemas. Sharing one of these is not prod reach.
const IGNORED_HOSTS = new Set([
  "github.com",
  "raw.githubusercontent.com",
  "docker.io",
  "registry-1.docker.io",
  "index.docker.io",
  "ghcr.io",
  "quay.io",
  "gcr.io",
  "registry.k8s.io",
  "kubernetes.io",
  "www.w3.org",
  "schemas.microsoft.com",
  "json.schemastore.org",
  "example.com",
  "example.org",
  "example.net",
  "localhost",
]);

// pass/pwd count only as whole key tokens (DB_PASS, MYSQL_PWD), so a key
// like DB_PASSAGE is not a credential.
const SECRET_KEY =
  /(password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credential|auth[_-]?key|signing[_-]?key|(?:^|[_-])(?:pass|pwd)(?:[_-]|$))/i;

export function fingerprint(value: string): string {
  const hex = crypto.createHash("sha256").update(value, "utf8").digest("hex");
  return `sha256:${hex.slice(0, 12)}`;
}

function tokensOf(text: string): string[] {
  // "non-prod" / "non prod" / "pre-prod" are single non-prod markers.
  // Splitting them naively would leave a bare "prod" token and classify
  // a non-prod environment as prod, the worst possible direction.
  const normalized = text
    .toLowerCase()
    .replace(/\bnon[-_\s]+prod(uction)?\b/g, "nonprod")
    .replace(/\bpre[-_\s]+prod(uction)?\b/g, "preprod");
  return normalized.split(/[^a-z0-9]+/).filter((t) => t.length > 0);
}

export function classify(
  nameAndPath: string,
  extraEvidence: string[],
): { environment: EnvClass; evidence: string[] } {
  const evidence: string[] = [];
  let prod = false;
  let nonProd = false;
  for (const token of tokensOf(nameAndPath)) {
    const cls = tokenClass(token);
    if (cls === "prod") {
      prod = true;
      evidence.push(`token "${token}" in name/path`);
    } else if (cls === "non-prod") {
      nonProd = true;
      evidence.push(`token "${token}" in name/path`);
    }
  }
  for (const extra of extraEvidence) {
    const value = extra.split(":").slice(1).join(":").trim().toLowerCase();
    for (const token of tokensOf(value)) {
      const cls = tokenClass(token);
      if (cls === "prod") {
        prod = true;
        evidence.push(extra);
      } else if (cls === "non-prod") {
        nonProd = true;
        evidence.push(extra);
      }
    }
  }
  const unique = [...new Set(evidence)].sort();
  if (prod && nonProd) {
    return { environment: "unknown", evidence: [...unique, "conflicting prod and non-prod tokens"] };
  }
  if (prod) return { environment: "prod", evidence: unique };
  if (nonProd) return { environment: "non-prod", evidence: unique };
  return { environment: "unknown", evidence: ["no prod or non-prod token in name/path"] };
}

function isPlaceholder(value: string): boolean {
  const v = value.trim();
  if (v.length === 0) return true;
  if (/^\$\{[^}]*\}$/.test(v)) return true; // ${VAR}
  if (/^\$[A-Z_][A-Z0-9_]*$/i.test(v)) return true; // $VAR
  if (/^\{\{.*\}\}$/.test(v)) return true; // {{ template }}
  if (/^<[^>]*>$/.test(v)) return true; // <placeholder>
  if (/^(changeme|change-me|placeholder|redacted|xxx+|\*+|null|none|true|false)$/i.test(v)) {
    return true;
  }
  if (/^(var\.|local\.|data\.|module\.|aws_|google_|azurerm_)/.test(v)) return true;
  if (/secretKeyRef|configMapKeyRef|valueFrom/.test(v)) return true;
  return false;
}

function cleanValue(raw: string): string {
  let v = raw.trim();
  // Strip trailing inline comment for unquoted YAML values.
  if (!v.startsWith('"') && !v.startsWith("'")) {
    const hash = v.indexOf(" #");
    if (hash >= 0) v = v.slice(0, hash).trim();
  }
  v = v.replace(/,$/, "").trim();
  if (
    (v.startsWith('"') && v.endsWith('"') && v.length >= 2) ||
    (v.startsWith("'") && v.endsWith("'") && v.length >= 2)
  ) {
    v = v.slice(1, -1);
  }
  return v.trim();
}

interface Extracted {
  endpoints: Set<string>;
  credentials: CredentialRef[];
  publicExposure: string[];
  hostNetwork: boolean;
  privileged: boolean;
  sensitiveAssets: Set<string>;
  images: string[];
  parseIssues: string[];
}

const HOST_KEY = /(host|endpoint|addr|address|url|uri|dsn|broker|cluster)/i;
const NOT_HOST_VALUES = new Set([
  "true",
  "false",
  "yes",
  "no",
  "host",
  "none",
  "null",
  "bridge",
  "default",
]);

function addEndpoint(
  set: Set<string>,
  hostRaw: string,
  options?: { allowSingleLabel?: boolean },
): void {
  // FQDN trailing dots and underscores in labels are the same host.
  const host = hostRaw.toLowerCase().replace(/^\.+/, "").replace(/\.+$/, "");
  if (!host || IGNORED_HOSTS.has(host) || NOT_HOST_VALUES.has(host)) return;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    if (host === "0.0.0.0" || host === "127.0.0.1") return;
    set.add(host);
    return;
  }
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(host)) return;
  // A single label (short Kubernetes service DNS, e.g. db-prod) counts
  // only when it came from an explicit host/endpoint key or a URL, where
  // the intent is unambiguous.
  if (!host.includes(".") && !options?.allowSingleLabel) return;
  set.add(host);
}

// Split a YAML flow body on top-level commas, respecting quotes and
// nested flow collections.
function splitFlow(inner: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote = "";
  let current = "";
  for (const ch of inner) {
    if (quote) {
      current += ch;
      if (ch === quote) quote = "";
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
    } else if (ch === "{" || ch === "[") {
      depth++;
      current += ch;
    } else if (ch === "}" || ch === "]") {
      depth--;
      current += ch;
    } else if (ch === "," && depth === 0) {
      parts.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current);
  return parts;
}

function extract(text: string): Extracted {
  const endpoints = new Set<string>();
  const credentials: CredentialRef[] = [];
  const seenCred = new Set<string>();
  const publicExposure: string[] = [];
  const sensitiveAssets = new Set<string>();
  const images: string[] = [];
  const parseIssues = new Set<string>();
  let hostNetwork = false;
  let privileged = false;

  const pushCred = (key: string, value: string) => {
    if (isPlaceholder(value)) return;
    const fp = fingerprint(value);
    const dedupe = `${key.toLowerCase()}|${fp}`;
    if (seenCred.has(dedupe)) return;
    seenCred.add(dedupe);
    credentials.push({ key, fingerprint: fp, plaintext: true });
  };

  const addIssue = (issue: string) => parseIssues.add(issue);

  const recordPortSpec = (specRaw: string) => {
    const spec = cleanValue(specRaw);
    // Long-syntax entries (target:, published:, host_ip:) are handled by
    // their own keys; a bare spec starts with a digit, dot or bracket.
    if (!spec || /^[A-Za-z]/.test(spec)) return;
    if (spec.startsWith("[::1]:") || spec.startsWith("127.0.0.1:")) return;
    const bare = spec.replace(/\/(tcp|udp|sctp)$/i, "");
    if (/^\d+$/.test(bare) || /^\d+-\d+$/.test(bare)) {
      // A single container port still publishes on an ephemeral host
      // port on all interfaces: that is public exposure.
      publicExposure.push(`published port ${bare} (ephemeral host port)`);
      return;
    }
    const parts = bare.split(":");
    if (parts.length >= 2) {
      const bind = parts.length >= 3 ? (parts[0] ?? "") : "";
      if (bind === "127.0.0.1" || bind === "::1") return;
      publicExposure.push(`published port ${bare}`);
    }
  };

  const processKv = (key: string, rawValue: string, depth = 0): void => {
    let value = cleanValue(rawValue);
    const keyLower = key.toLowerCase();

    // YAML anchor: the real value sits right after the anchor name.
    const anchor = value.match(/^&[A-Za-z0-9_-]+\s+(.+)$/s);
    if (anchor?.[1]) value = cleanValue(anchor[1]);
    if (/^\*[A-Za-z0-9_-]+$/.test(value)) {
      if (SECRET_KEY.test(key) || HOST_KEY.test(key)) {
        addIssue(
          `alias value for ${key} is not evaluated; inline the value or verify manually`,
        );
      }
      return;
    }

    // Flow mapping: environment: {DATABASE_HOST: db.prod.internal, ...}
    if (value.startsWith("{") && value.endsWith("}")) {
      const inner = value.slice(1, -1).trim();
      if (!inner) return;
      let parsed = 0;
      for (const entry of splitFlow(inner)) {
        const m = entry.match(/^\s*"?([A-Za-z0-9_.\-/]+)"?\s*[:=]\s*(.+)$/s);
        if (m?.[1] && m[2] && depth < 4) {
          processKv(m[1], m[2], depth + 1);
          parsed++;
        }
      }
      if (parsed === 0) {
        addIssue(`flow mapping for ${key} could not be parsed; verify manually`);
      }
      return;
    }

    // Flow sequence: environment: ["DB_PASSWORD=...", ...], ports: ["8080"]
    if (value.startsWith("[") && value.endsWith("]")) {
      const inner = value.slice(1, -1).trim();
      if (!inner) return;
      for (const entry of splitFlow(inner)) {
        const e = cleanValue(entry);
        if (keyLower === "ports") {
          recordPortSpec(e);
          continue;
        }
        const m = e.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s);
        if (m?.[1] && depth < 4) processKv(m[1], m[2] ?? "", depth + 1);
        else if (e.startsWith("{") && depth < 4) processKv(key, e, depth + 1);
      }
      return;
    }

    if (/^[|>][+-]?\d*$/.test(value)) {
      // A block-scalar header with no readable body (flow context).
      // Never fingerprint the header character itself.
      addIssue(`block scalar value for ${key} could not be read; verify manually`);
      return;
    }

    if (SECRET_KEY.test(key) && value && !/^(true|false)$/i.test(value)) {
      // A secret-like key whose value is itself a URL was handled by the
      // URL scan; fingerprint the whole value only when it is not a URL.
      if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) pushCred(key, value);
    }

    if (HOST_KEY.test(key) && keyLower !== "hostnetwork" && keyLower !== "hostport") {
      const firstLine = (value.split("\n")[0] ?? "").trim();
      const hostMatch = firstLine.match(
        /^([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\.?)(?::\d+)?(?:\/.*)?$/,
      );
      if (hostMatch?.[1]) addEndpoint(endpoints, hostMatch[1], { allowSingleLabel: true });
      const ipMatch = firstLine.match(/^(\d+\.\d+\.\d+\.\d+)(?::\d+)?$/);
      if (ipMatch?.[1]) addEndpoint(endpoints, ipMatch[1]);
    }

    if (keyLower === "image" && value) images.push(value);
    if (keyLower === "network_mode" && value.toLowerCase() === "host") hostNetwork = true;
    if (keyLower === "hostnetwork" && value.toLowerCase() === "true") hostNetwork = true;
    if (keyLower === "privileged" && value.toLowerCase() === "true") privileged = true;
    if (keyLower === "type" && /^(loadbalancer|nodeport)$/i.test(value)) {
      publicExposure.push(`kubernetes service type ${value}`);
    }
    if (keyLower === "hostport" && /^\d+$/.test(value)) {
      publicExposure.push(`hostPort ${value}`);
    }
    if (/0\.0\.0\.0\/0/.test(value)) {
      publicExposure.push("ingress open to 0.0.0.0/0");
    }
    if (
      /^(public|publicly_accessible|public_access)$/i.test(key) &&
      value.toLowerCase() === "true"
    ) {
      publicExposure.push(`${key} = true`);
    }
    if (keyLower === "ports" && value) recordPortSpec(value);
  };

  const lines = text.split("\n");
  let inPorts = false;
  let portsIndent = -1;
  // Kubernetes env entries split the name and the value across lines:
  //   - name: DB_PASSWORD
  //     value: ...
  let pendingEnvName: string | null = null;

  for (let idx = 0; idx < lines.length; idx++) {
    const line = (lines[idx] ?? "").replace(/\r$/, "");
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
    const indent = line.length - line.trimStart().length;

    // URLs anywhere: endpoint host + optional embedded credential.
    for (const match of line.matchAll(
      /([a-z][a-z0-9+.-]*):\/\/([^/@\s"']+@)?([a-zA-Z0-9._-]+)(?::\d+)?/g,
    )) {
      const scheme = (match[1] ?? "").toLowerCase();
      const userinfo = match[2] ?? "";
      const host = match[3] ?? "";
      if (scheme === "s3" || scheme === "gs") {
        sensitiveAssets.add("object-storage bucket reference");
        continue;
      }
      addEndpoint(endpoints, host, { allowSingleLabel: true });
      if (userinfo.includes(":")) {
        const password = userinfo.slice(userinfo.indexOf(":") + 1).replace(/@$/, "");
        if (password) {
          let decoded = password;
          try {
            decoded = decodeURIComponent(password);
          } catch {
            decoded = password;
          }
          pushCred(`${scheme} url password`, decoded);
        }
      }
    }

    if (/^<<\s*:/.test(trimmed)) {
      addIssue(
        "YAML merge key (<<) is not evaluated; inline the merged values or verify manually",
      );
    }

    // Key/value pairs: YAML "key: value", env "KEY=value" (optionally
    // "export KEY=value"), tf 'key = "value"'.
    const probe = trimmed.replace(/^(-\s*)?export\s+/, "$1");
    const kv =
      probe.match(/^-?\s*"?([A-Za-z0-9_.\-/]+)"?\s*[:=]\s*(.+)$/) ??
      probe.match(/^([A-Za-z0-9_]+)\s*=\s*(.+)$/);
    if (kv) {
      const key = kv[1] ?? "";
      const rawValue = kv[2] ?? "";
      const value = cleanValue(rawValue);
      const keyLower = key.toLowerCase();

      if (/^[|>][+-]?\d*\s*(#.*)?$/.test(value)) {
        // Block scalar: the value is the indented body that follows.
        // Read it; never fingerprint the "|" or ">" header itself.
        const body: string[] = [];
        for (let j = idx + 1; j < lines.length; j++) {
          const bodyLine = (lines[j] ?? "").replace(/\r$/, "");
          if (!bodyLine.trim()) {
            body.push("");
            continue;
          }
          const bodyIndent = bodyLine.length - bodyLine.trimStart().length;
          if (bodyIndent <= indent) break;
          body.push(bodyLine.trim());
        }
        const joined = body.join("\n").trim();
        if (!joined) {
          addIssue(`block scalar value for ${key} is empty or unreadable; verify manually`);
        } else if (keyLower === "value" && pendingEnvName) {
          if (SECRET_KEY.test(pendingEnvName)) pushCred(pendingEnvName, joined);
          else if (HOST_KEY.test(pendingEnvName)) {
            const hostMatch = joined.match(
              /^([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\.?)(?::\d+)?(?:\/.*)?$/,
            );
            if (hostMatch?.[1]) {
              addEndpoint(endpoints, hostMatch[1], { allowSingleLabel: true });
            }
          }
        } else {
          processKv(key, joined);
        }
        if (keyLower !== "name") pendingEnvName = null;
      } else {
        if (keyLower === "name") {
          pendingEnvName = value;
        } else if (keyLower === "value" && pendingEnvName) {
          if (SECRET_KEY.test(pendingEnvName)) {
            if (value && !/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
              pushCred(pendingEnvName, value);
            }
          } else if (HOST_KEY.test(pendingEnvName)) {
            const hostMatch = value.match(
              /^([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\.?)(?::\d+)?(?:\/.*)?$/,
            );
            if (hostMatch?.[1]) {
              addEndpoint(endpoints, hostMatch[1], { allowSingleLabel: true });
            }
          }
          pendingEnvName = null;
        } else {
          pendingEnvName = null;
        }
        processKv(key, rawValue);
      }
    }

    // Compose published ports: track the ports: block by indentation.
    if (/^ports\s*:/.test(trimmed)) {
      inPorts = true;
      portsIndent = indent;
    } else if (inPorts && trimmed && indent <= portsIndent && !trimmed.startsWith("-")) {
      inPorts = false;
    }
    if (inPorts && trimmed.startsWith("-")) {
      recordPortSpec(trimmed.slice(1).trim());
    }
    // Long-syntax compose ports.
    const published = trimmed.match(/^-?\s*published\s*:\s*"?(\d+)"?/);
    if (published?.[1]) publicExposure.push(`published port ${published[1]}`);

    // Ingress hosts, in both list ("- host:") and mapping ("host:") form.
    const ingressHost = trimmed.match(/^-?\s*host\s*:\s*"?([a-zA-Z0-9._-]+)"?\s*$/);
    if (ingressHost?.[1]) {
      const host = ingressHost[1].toLowerCase().replace(/\.+$/, "");
      if (host.includes(".")) publicExposure.push(`ingress host ${host}`);
    }

    // Sensitive-asset hints: labels only, never the value.
    const lower = line.toLowerCase();
    if (/\.safetensors|model[_-]?weights|weights[_-]?path|checkpoint/.test(lower)) {
      sensitiveAssets.add("model weights / checkpoint reference");
    }
    if (/dataset|training[_-]?data/.test(lower) && /(bucket|path|url|uri|s3|gs:)/.test(lower)) {
      sensitiveAssets.add("dataset reference");
    }
    if (/(^|[^a-z])bucket([^a-z]|$)/.test(lower) && /[:=]/.test(line)) {
      sensitiveAssets.add("object-storage bucket reference");
    }
  }

  return {
    endpoints,
    credentials: credentials.sort((a, b) =>
      `${a.key}|${a.fingerprint}`.localeCompare(`${b.key}|${b.fingerprint}`),
    ),
    publicExposure: [...new Set(publicExposure)].sort(),
    hostNetwork,
    privileged,
    sensitiveAssets,
    images: [...new Set(images)].sort(),
    parseIssues: [...parseIssues].sort(),
  };
}

export function floatingTag(image: string): boolean {
  const withoutDigest = image.split("@")[0] ?? image;
  if (image.includes("@sha256:")) return false;
  const lastSegment = withoutDigest.split("/").pop() ?? withoutDigest;
  const colon = lastSegment.lastIndexOf(":");
  if (colon < 0) return true; // untagged floats to latest
  const tag = lastSegment.slice(colon + 1);
  return tag === "latest" || tag === "";
}

function extraClassificationEvidence(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    const ns = trimmed.match(/^namespace\s*:\s*"?([A-Za-z0-9._-]+)"?$/);
    if (ns?.[1]) out.push(`namespace: ${ns[1]}`);
    const envLabel = trimmed.match(
      /^(?:env|environment|app\.kubernetes\.io\/environment)\s*[:=]\s*"?([A-Za-z0-9._-]+)"?$/i,
    );
    if (envLabel?.[1]) out.push(`environment label: ${envLabel[1]}`);
    const tfEnv = trimmed.match(/^Environment\s*=\s*"([A-Za-z0-9._-]+)"/);
    if (tfEnv?.[1]) out.push(`environment label: ${tfEnv[1]}`);
  }
  return out;
}

interface RawItem {
  name: string;
  kind: string;
  text: string;
}

function splitCompose(text: string): RawItem[] | null {
  const lines = text.split("\n");
  let servicesIdx = -1;
  for (let i = 0; i < lines.length; i++) {
    if (/^services\s*:\s*$/.test((lines[i] ?? "").trimEnd())) {
      servicesIdx = i;
      break;
    }
  }
  if (servicesIdx < 0) return null;
  const items: RawItem[] = [];
  let current: { name: string; lines: string[] } | null = null;
  for (let i = servicesIdx + 1; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (/^\S/.test(line) && line.trim()) break; // next top-level key
    const serviceMatch = line.match(/^ {2}([A-Za-z0-9_.-]+)\s*:\s*$/);
    if (serviceMatch?.[1]) {
      if (current) items.push({ name: current.name, kind: "compose-service", text: current.lines.join("\n") });
      current = { name: serviceMatch[1], lines: [line] };
    } else if (current) {
      current.lines.push(line);
    }
  }
  if (current) items.push({ name: current.name, kind: "compose-service", text: current.lines.join("\n") });
  return items.length > 0 ? items : null;
}

function splitKubernetes(text: string): RawItem[] | null {
  const docs = text.split(/^---\s*$/m).filter((d) => d.trim().length > 0);
  const items: RawItem[] = [];
  for (const doc of docs) {
    const kind = doc.match(/^kind\s*:\s*(\S+)\s*$/m)?.[1];
    if (!kind) continue;
    // metadata.name is the first indented name: under metadata:
    const name =
      doc.match(/^metadata\s*:\s*\n(?:[ \t]+.*\n)*?[ \t]+name\s*:\s*"?([A-Za-z0-9._-]+)"?/m)?.[1] ??
      doc.match(/^\s+name\s*:\s*"?([A-Za-z0-9._-]+)"?/m)?.[1] ??
      "unnamed";
    items.push({ name: `${kind}/${name}`, kind: "kubernetes", text: doc });
  }
  return items.length > 0 ? items : null;
}

function splitTerraform(text: string): RawItem[] {
  const items: RawItem[] = [];
  const blockStart = /^(resource|data|module|provider|variable|output|locals)\b\s*(?:"([^"]+)")?\s*(?:"([^"]+)")?\s*\{/gm;
  let match: RegExpExecArray | null;
  while ((match = blockStart.exec(text)) !== null) {
    const start = match.index;
    let depth = 0;
    let end = text.length;
    for (let i = start; i < text.length; i++) {
      const ch = text[i];
      if (ch === "{") depth++;
      else if (ch === "}") {
        depth--;
        if (depth === 0) {
          end = i + 1;
          break;
        }
      }
    }
    const type = match[1] ?? "block";
    const label = [match[2], match[3]].filter(Boolean).join(".");
    items.push({
      name: label ? `${type}.${label}` : type,
      kind: "terraform",
      text: text.slice(start, end),
    });
    blockStart.lastIndex = end;
  }
  if (items.length === 0 && text.trim()) {
    items.push({ name: "terraform", kind: "terraform", text });
  }
  return items;
}

function unparseableReason(file: string, text: string): string | null {
  const lower = file.toLowerCase();
  if (lower.endsWith(".yml") || lower.endsWith(".yaml")) {
    if (/^\t/m.test(text) || /^ +\t/m.test(text)) {
      return "tab indentation is not valid YAML";
    }
    let brackets = 0;
    let braces = 0;
    for (const ch of text) {
      if (ch === "[") brackets++;
      else if (ch === "]") brackets--;
      else if (ch === "{") braces++;
      else if (ch === "}") braces--;
      if (brackets < 0 || braces < 0) return "unbalanced flow brackets";
    }
    if (brackets !== 0) return "unclosed flow sequence '['";
    if (braces !== 0) return "unclosed flow mapping '{'";
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed === "---") continue;
      if (/^:{2,}/.test(trimmed)) return "mapping key missing before ':'";
    }
    return null;
  }
  if (lower.endsWith(".tf") || lower.endsWith(".tfvars")) {
    let depth = 0;
    for (const ch of text) {
      if (ch === "{") depth++;
      else if (ch === "}") depth--;
      if (depth < 0) return "unbalanced braces";
    }
    if (depth !== 0) return "unclosed block brace '{'";
    return null;
  }
  if (/(^|\/)\.env/.test(lower) || lower.endsWith(".env")) {
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (!/^(export\s+)?[A-Za-z_][A-Za-z0-9_]*=/.test(trimmed)) {
        return "env line without KEY=value shape";
      }
    }
    return null;
  }
  return null;
}

function isScannable(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return (
    lower.endsWith(".yml") ||
    lower.endsWith(".yaml") ||
    lower.endsWith(".tf") ||
    lower.endsWith(".tfvars") ||
    lower === ".env" ||
    lower.startsWith(".env.") ||
    lower.endsWith(".env")
  );
}

function walk(
  root: string,
  dir: string,
  out: string[],
  unsupported: { file: string; reason: string }[],
): void {
  const entries = fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      // Symlinks are not followed (they can point outside the root or
      // loop), but a symlinked definition tree must never be a silent
      // skip: report it so the gate cannot pass over it unseen.
      if (SKIP_DIRS.has(entry.name)) continue;
      let targetIsDir = false;
      try {
        targetIsDir = fs.statSync(full).isDirectory();
      } catch {
        targetIsDir = false;
      }
      if (targetIsDir || isScannable(entry.name)) {
        unsupported.push({
          file: path.relative(root, full).split(path.sep).join("/"),
          reason:
            "symlinked path is not followed; scan its target explicitly " +
            "or replace the link with the real definitions",
        });
      }
      continue;
    }
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walk(root, full, out, unsupported);
    } else if (entry.isFile() && isScannable(entry.name)) {
      out.push(full);
    }
  }
}

export function scan(rootInput: string): ScanResult {
  const root = path.resolve(rootInput);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`root is not a directory: ${rootInput}`);
  }
  const files: string[] = [];
  const unsupported: { file: string; reason: string }[] = [];
  walk(root, root, files, unsupported);
  const items: Item[] = [];
  const unparseable: { file: string; reason: string }[] = [];

  for (const full of files) {
    const rel = path.relative(root, full).split(path.sep).join("/");
    const text = fs.readFileSync(full, "utf8");
    const problem = unparseableReason(rel, text);
    if (problem) {
      unparseable.push({ file: rel, reason: problem });
      continue;
    }
    const lower = rel.toLowerCase();
    let rawItems: RawItem[];
    if (lower.endsWith(".tf")) {
      rawItems = splitTerraform(text);
    } else if (lower.endsWith(".tfvars")) {
      rawItems = [{ name: path.basename(rel), kind: "terraform", text }];
    } else if (/(^|\/)\.env/.test(lower) || lower.endsWith(".env")) {
      rawItems = [{ name: path.basename(rel), kind: "env-file", text }];
    } else {
      rawItems =
        splitCompose(text) ??
        splitKubernetes(text) ?? [{ name: path.basename(rel), kind: "yaml", text }];
    }
    for (const raw of rawItems) {
      const extracted = extract(raw.text);
      const { environment, evidence } = classify(
        `${rel} ${raw.name}`,
        extraClassificationEvidence(raw.text),
      );
      items.push({
        id: `${rel}#${raw.name}`,
        name: raw.name,
        kind: raw.kind,
        file: rel,
        environment,
        classificationEvidence: evidence,
        endpoints: [...extracted.endpoints].sort(),
        credentials: extracted.credentials,
        publicExposure: extracted.publicExposure,
        hostNetwork: extracted.hostNetwork,
        privileged: extracted.privileged,
        sensitiveAssets: [...extracted.sensitiveAssets].sort(),
        images: extracted.images,
        floatingImages: extracted.images.filter(floatingTag).sort(),
        parseIssues: extracted.parseIssues,
      });
    }
  }

  items.sort((a, b) => a.id.localeCompare(b.id));
  unparseable.sort((a, b) => a.file.localeCompare(b.file));
  unsupported.sort((a, b) => a.file.localeCompare(b.file));
  return { root: rootInput, items, unparseable, unsupported, filesScanned: files.length };
}

export function check(rootInput: string): CheckResult {
  const scanned = scan(rootInput);
  const findings: Finding[] = [];
  const edges: Edge[] = [];
  const prod = scanned.items.filter((i) => i.environment === "prod");
  const nonProd = scanned.items.filter((i) => i.environment === "non-prod");
  const unknown = scanned.items.filter((i) => i.environment === "unknown");

  const add = (finding: Finding) => findings.push(finding);

  if (scanned.items.length === 0) {
    // An empty scan is a mispointed root until proven otherwise. It must
    // never pass CI green.
    add({
      severity: "review",
      code: "EMPTY_TREE",
      item: "(root)",
      file: scanned.root,
      message:
        `no definition items found under root "${scanned.root}" ` +
        `(${scanned.filesScanned} files scanned); check that --root points at the tree ` +
        `holding your compose, Kubernetes, Terraform or .env definitions - an empty scan cannot pass`,
    });
  }

  for (const bad of scanned.unparseable) {
    add({
      severity: "review",
      code: "UNPARSEABLE_FILE",
      item: bad.file,
      file: bad.file,
      message: `unparseable definition (${bad.reason}); reachability cannot be verified for this file`,
    });
  }

  for (const bad of scanned.unsupported) {
    add({
      severity: "review",
      code: "UNSUPPORTED_CONSTRUCT",
      item: bad.file,
      file: bad.file,
      message: `unsupported construct (${bad.reason}); reachability cannot be verified for this path`,
    });
  }

  for (const item of scanned.items) {
    for (const issue of item.parseIssues) {
      add({
        severity: "review",
        code: "UNSUPPORTED_CONSTRUCT",
        item: item.id,
        file: item.file,
        message: `unsupported construct: ${issue}`,
      });
    }
  }

  // Non-prod and unknown items are judged by the same rules. Unknown is
  // not a free pass: an item that cannot be classified but shares a
  // credential or endpoint with prod, or is public with a credential or
  // sensitive asset, is exactly the reach this gate exists to catch.
  const evaluate = (item: Item) => {
    const label = item.environment === "unknown" ? "unknown-environment" : "non-prod";
    let hasProdReach = false;

    for (const other of prod) {
      for (const cred of item.credentials) {
        const shared = other.credentials.find((c) => c.fingerprint === cred.fingerprint);
        if (shared) {
          hasProdReach = true;
          edges.push({
            type: "shared-credential",
            from: item.id,
            to: other.id,
            detail: `${cred.key} ${cred.fingerprint}`,
          });
          add({
            severity: "deny",
            code: "SHARED_CREDENTIAL",
            item: item.id,
            file: item.file,
            relatedItem: other.id,
            message:
              `${label} item shares a credential with prod item ${other.id} ` +
              `(key ${cred.key}, fingerprint ${cred.fingerprint}; value never printed)`,
          });
        }
      }
      for (const host of item.endpoints) {
        if (other.endpoints.includes(host)) {
          hasProdReach = true;
          edges.push({ type: "shared-endpoint", from: item.id, to: other.id, detail: host });
          add({
            severity: "deny",
            code: "SHARED_ENDPOINT",
            item: item.id,
            file: item.file,
            relatedItem: other.id,
            message: `${label} item references endpoint ${host}, which prod item ${other.id} also references`,
          });
        }
      }
    }

    const isPublic = item.publicExposure.length > 0;
    if (isPublic && item.credentials.length > 0) {
      add({
        severity: "deny",
        code: "PUBLIC_WITH_CREDENTIAL",
        item: item.id,
        file: item.file,
        message:
          `${label} item is publicly exposed (${item.publicExposure.join("; ")}) ` +
          `and holds credential key(s) ${item.credentials.map((c) => c.key).join(", ")}`,
      });
    } else if (isPublic && item.sensitiveAssets.length > 0) {
      add({
        severity: "deny",
        code: "PUBLIC_WITH_SENSITIVE_ASSET",
        item: item.id,
        file: item.file,
        message:
          `${label} item is publicly exposed (${item.publicExposure.join("; ")}) ` +
          `and references sensitive asset(s): ${item.sensitiveAssets.join(", ")}`,
      });
    } else if (isPublic) {
      add({
        severity: "review",
        code: "PUBLIC_EXPOSURE",
        item: item.id,
        file: item.file,
        message: `${label} item is publicly exposed (${item.publicExposure.join("; ")})`,
      });
    }

    if ((item.hostNetwork || item.privileged) && hasProdReach) {
      add({
        severity: "deny",
        code: "HOST_NETWORK_WITH_PROD_REACH",
        item: item.id,
        file: item.file,
        message:
          `${label} item uses ${item.hostNetwork ? "host networking" : "privileged mode"} ` +
          `and has a prod reachability edge (shared endpoint or credential)`,
      });
    } else if (item.hostNetwork || item.privileged) {
      add({
        severity: "review",
        code: "HOST_NETWORK",
        item: item.id,
        file: item.file,
        message: `${label} item uses ${item.hostNetwork ? "host networking" : "privileged mode"}; no prod edge found in definitions, but the blast radius is host-wide`,
      });
    }

    if (item.environment === "non-prod") {
      for (const cred of item.credentials) {
        if (cred.plaintext) {
          add({
            severity: "review",
            code: "PLAINTEXT_SECRET",
            item: item.id,
            file: item.file,
            message: `plaintext secret-like value in non-prod definition (key ${cred.key}, fingerprint ${cred.fingerprint}; value never printed)`,
          });
        }
      }
      for (const image of item.floatingImages) {
        add({
          severity: "review",
          code: "FLOATING_IMAGE_TAG",
          item: item.id,
          file: item.file,
          message: `non-prod item uses floating image tag ${image}; pin an exact tag or digest`,
        });
      }
    }
  };

  for (const item of nonProd) evaluate(item);
  for (const item of unknown) {
    evaluate(item);
    if (item.classificationEvidence.some((e) => e.includes("conflicting"))) {
      add({
        severity: "review",
        code: "UNKNOWN_ENV_CONFLICT",
        item: item.id,
        file: item.file,
        message:
          `environment classification is unknown because prod and non-prod tokens conflict ` +
          `(${item.classificationEvidence.join("; ")}); rename so reachability can be judged`,
      });
    }
    if (item.credentials.length > 0) {
      add({
        severity: "review",
        code: "UNKNOWN_ENV_WITH_CREDENTIAL",
        item: item.id,
        file: item.file,
        message:
          `environment classification is unknown for an item holding credential key(s) ` +
          `${item.credentials.map((c) => c.key).join(", ")}; name it prod or non-prod so reachability can be judged`,
      });
    }
  }

  const severityRank = (s: Severity) => (s === "deny" ? 0 : 1);
  findings.sort(
    (a, b) =>
      severityRank(a.severity) - severityRank(b.severity) ||
      a.item.localeCompare(b.item) ||
      a.code.localeCompare(b.code) ||
      a.message.localeCompare(b.message),
  );
  const edgeKey = (e: Edge) => `${e.type}|${e.from}|${e.to}|${e.detail}`;
  const uniqueEdges = [...new Map(edges.map((e) => [edgeKey(e), e])).values()].sort((a, b) =>
    edgeKey(a).localeCompare(edgeKey(b)),
  );

  const deny = findings.filter((f) => f.severity === "deny").length;
  const review = findings.filter((f) => f.severity === "review").length;
  const verdict: Verdict = deny > 0 ? "DENY" : review > 0 ? "REVIEW" : "PASS";

  const itemVerdicts = scanned.items.map((item) => {
    const own = findings.filter((f) => f.item === item.id);
    const itemVerdict: Verdict = own.some((f) => f.severity === "deny")
      ? "DENY"
      : own.length > 0
        ? "REVIEW"
        : "PASS";
    return { item: item.id, environment: item.environment, verdict: itemVerdict };
  });

  return {
    verdict,
    exitCode: verdict === "DENY" ? 2 : verdict === "REVIEW" ? 1 : 0,
    findings,
    edges: uniqueEdges,
    itemVerdicts,
    counts: {
      items: scanned.items.length,
      prod: prod.length,
      nonProd: nonProd.length,
      unknown: unknown.length,
      filesScanned: scanned.filesScanned,
      deny,
      review,
      findings: findings.length,
      edges: uniqueEdges.length,
    },
    scan: scanned,
  };
}

export function inventoryJson(scanned: ScanResult): Record<string, unknown> {
  return {
    tool: "testreach",
    version: VERSION,
    root: scanned.root,
    filesScanned: scanned.filesScanned,
    items: scanned.items.map((item) => ({
      id: item.id,
      name: item.name,
      kind: item.kind,
      file: item.file,
      environment: item.environment,
      classificationEvidence: item.classificationEvidence,
      endpoints: item.endpoints,
      credentials: item.credentials.map((c) => ({
        key: c.key,
        fingerprint: c.fingerprint,
        plaintext: c.plaintext,
      })),
      publicExposure: item.publicExposure,
      hostNetwork: item.hostNetwork,
      privileged: item.privileged,
      sensitiveAssets: item.sensitiveAssets,
      images: item.images,
      floatingImages: item.floatingImages,
      parseIssues: item.parseIssues,
    })),
    unparseable: scanned.unparseable,
    unsupported: scanned.unsupported,
  };
}

export function receipt(result: CheckResult): Record<string, unknown> {
  return {
    tool: "testreach",
    version: VERSION,
    verdict: result.verdict,
    exitCode: result.exitCode,
    counts: result.counts,
    items: result.itemVerdicts,
    findings: result.findings,
    edges: result.edges,
    note:
      "Receipt contains no file contents and no secret values. Credential " +
      "fingerprints are truncated SHA-256. A PASS means no reachability edge " +
      "was found in the scanned definitions, not that staging cannot reach prod.",
  };
}
