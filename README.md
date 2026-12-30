# testreach

Can your staging or test environment reach prod? testreach builds the cross-environment reachability graph from the docker-compose, Kubernetes, Terraform and .env definitions already in your repo - shared credential fingerprints, shared endpoint hosts, public exposure, host networking - and gates it in CI with a PASS / REVIEW / DENY verdict. Offline, deterministic, zero runtime dependencies, and credential values are never printed.

![testreach demo: staging sharing the prod DB host and credential is denied, isolated staging passes, a public staging port is flagged for review](demo/testreach-demo.gif)

## Why this exists

Google disclosed on 2026-12-29 that an attacker entered a standalone cloud testing environment on 2026-12-24/25 through a vulnerability involving an employee credential and copied code from versions of Gemini 4 Hydrogen and Gemini 4 Carbon; Alphabet filed a Form 8-K the same day. What code was taken, and whether model weights were included, was not stated. Run `testreach explain incident` for the sourced summary and its caveats.

The general lesson does not depend on the details: a "testing" label lowers the bar for segmentation, egress monitoring and holiday cover, even when the environment holds production-grade assets. Generic IaC scanners flag single-resource misconfigurations. They do not answer the operator question: which of my non-prod environments can actually reach production - through a shared credential, a shared database or object endpoint, public exposure, or host networking - and which of those hold sensitive assets?

testreach answers that from definitions you already commit. It complements a general scanner; it does not replace one.

## Install from source

Requires Node.js 20 or newer. Zero runtime dependencies.

```bash
git clone https://github.com/techdevfun/testreach.git
cd testreach
npm ci --ignore-scripts --no-audit --no-fund && npm run build
```

Then run it as `node dist/cli.js <command>`, or link the `testreach` bin from `package.json` into your PATH. The examples below write `testreach` for brevity.

## Quick start: see staging reach prod, then not

```bash
testreach replay
```

Replay builds a synthetic tree in a temp directory and runs three real checks. Real output:

```text
1. Staging shares the prod DB host and the prod credential.
   check verdict: DENY (exit 2)
   - [SHARED_CREDENTIAL] non-prod item shares a credential with prod item
     prod/docker-compose.yml#api-prod (key postgres url password,
     fingerprint sha256:9b73f425fed3; value never printed)
   - [SHARED_ENDPOINT] non-prod item references endpoint db.prod.internal,
     which prod item prod/docker-compose.yml#api-prod also references
   - [PLAINTEXT_SECRET] plaintext secret-like value in non-prod definition
     (key postgres url password, fingerprint sha256:9b73f425fed3; value
     never printed)

2. Staging repointed to its own DB, its own credential by reference,
   loopback-only port.
   check verdict: PASS (exit 0)
   - no reachability edge found in the definitions

3. Same isolated staging, but the port is published publicly.
   check verdict: REVIEW (exit 1)
   - [PUBLIC_EXPOSURE] non-prod item is publicly exposed (published port
     8080:8080)
```

Then point it at your own tree:

```bash
testreach inventory --root .
testreach check --root . --out testreach-receipt.json
```

## Commands

### inventory

Scan a tree and report environments, services, endpoints, public exposure and the classification evidence behind each item. Credential key names appear with truncated SHA-256 fingerprints; values never appear.

```bash
testreach inventory --root examples
```

```text
testreach inventory of examples (4 files, 4 items)
  prod     prod/docker-compose.yml#api-prod (compose-service) endpoints=[db.prod.internal]
           classified by: token "prod" in name/path
  prod     prod/main.tf#resource.aws_db_instance.prod (terraform) endpoints=[db.prod.internal]
           classified by: environment label: prod; token "prod" in name/path
  non-prod staging/docker-compose.yml#api-staging (compose-service) endpoints=[db.staging.internal]
           classified by: token "staging" in name/path
  non-prod staging/worker.yaml#Deployment/worker-staging (kubernetes) endpoints=[db.staging.internal]
           classified by: namespace: staging; token "staging" in name/path
```

Add `--json` for machine-readable output. Unparseable files are listed, never silently skipped.

### check

Judge reachability and exit with the verdict code: PASS 0, REVIEW 1, DENY 2. Usage errors exit 64 so CI can tell them apart from a verdict.

```bash
testreach check --root . [--json] [--out receipt.json]
```

| Verdict | Rule |
|---|---|
| DENY | Non-prod or unknown-environment item shares a credential fingerprint with a prod item |
| DENY | Non-prod or unknown-environment item references an endpoint host a prod item also references |
| DENY | Non-prod or unknown-environment item is publicly exposed and holds a credential or a sensitive-asset hint (model weights, checkpoint, dataset, bucket) |
| DENY | Non-prod or unknown-environment item uses host networking or privileged mode and has a prod edge |
| REVIEW | Public exposure on its own, in non-prod or unknown |
| REVIEW | Plaintext secret-like value in a non-prod definition (key name only) |
| REVIEW | Floating image tag (`latest` or untagged) in non-prod |
| REVIEW | Unknown environment classification for an item holding credentials, or conflicting prod/non-prod tokens |
| REVIEW | Unparseable definition file, or an unsupported construct (symlinked tree, YAML merge key or alias value, unreadable block scalar) |
| REVIEW | Empty scan: no definition items found under `--root`, so the root is probably wrong |

A prod item with no non-prod counterpart is not a finding: absence is not reachability. The receipt JSON carries per-item verdicts, findings, counts and graph edges. It contains no file contents and no secret values.

### replay

The synthetic DENY, PASS, REVIEW walkthrough above. Offline, deterministic, self-cleaning.

### explain

```bash
testreach explain incident   # the December 2026 disclosure, with caveats
testreach explain reach      # how reachability is judged
testreach explain limits     # what a PASS does not prove
```

### mcp

Stdio MCP server exposing `inventory`, `check` and `explain` as read-only tools, so an AI assistant can ask "can staging reach prod in this repo?" and get the receipt instead of a guess.

```bash
testreach mcp
```

## GitHub Action

Composite action, read-only. Pin a version tag:

```yaml
name: testreach
on: [pull_request]

permissions:
  contents: read

jobs:
  reachability:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: techdevfun/testreach@v0.1.0
        with:
          root: .
```

Outputs: `verdict` (PASS, REVIEW or DENY) and `findings` (count). The step exits with the verdict code, so REVIEW and DENY fail the job.

## How classification works

Each service or resource is classified from name and path tokens, Kubernetes namespace, and environment labels: `prod` / `production` / `live` / `prd` (numbered variants such as `prod2` count too) versus `test` / `testing` / `staging` / `stage` / `dev` / `qa` / `sandbox` / `preview` / `non-prod` / `nonprod` / `preprod` / `uat` / `sit` / `integration` / `demo` / `beta` / `canary`. Conflicting tokens, or no token at all, classify as unknown. Unknown is not a free pass: unknown items are judged by the same reachability rules as non-prod, conflicting tokens are a REVIEW finding, and an unknown item holding credentials is REVIEW. The evidence is printed per item so a wrong classification is easy to spot and fix by renaming.

Inputs scanned under `--root`: docker-compose YAML (per service), Kubernetes YAML (multi-doc, per object), Terraform `.tf` files (subset parser, per block), `.tfvars` files, and `.env*` / `*.env` files. Extracted per item: endpoint hostnames (including single-label service names from explicit host keys, trailing-dot FQDNs and underscore labels), credential fingerprints (including `export KEY=value`, `DB_PASS` / `MYSQL_PWD` style keys, block-scalar values and flow-style `environment: {...}` mappings), public exposure (published ports including a single `"8080"` ephemeral publish, ingress hosts in `- host:` list form, LoadBalancer/NodePort, hostPort, `0.0.0.0/0`), host networking and privileged flags, sensitive-asset hints, and image tags. Loopback-only port publishes (`127.0.0.1:8080:8080`) are not public exposure. Credential references such as `${STAGING_DB_PASSWORD}` or `secretKeyRef` are not plaintext and are never fingerprinted. Symlinked definition trees are not followed; they are reported as REVIEW instead of being silently skipped, and an empty scan is REVIEW, never PASS.

## How it compares

- **Checkov** and **Trivy** (`trivy config`, which absorbed tfsec) are general IaC scanners with large policy catalogs across many formats. They judge whether a single resource is misconfigured. They do not build the graph between your staging definitions and your prod definitions, and they do not compare credential fingerprints across environments.
- **Terrascan** covered similar ground with Rego policies, but the project is archived and unmaintained; new pipelines should not start on it.
- **Polaris** and **kube-score** are Kubernetes best-practice validators - workload configuration quality, probes, limits, securityContext. Polaris also runs against a live cluster and at admission time, which testreach never does.

testreach is narrower than all of them on purpose: one question, answered deterministically and offline, in CI and over MCP. Run it next to a general scanner, not instead of one.

## Honest limits

Definitions are not reality. testreach sees compose, Kubernetes, Terraform and .env definitions in the scanned tree, not cloud IAM, VPC peering, security groups defined outside the tree, or runtime state. A PASS means no reachability edge was found in those definitions, not that staging cannot reach prod.

Credential fingerprinting detects identical values, not equivalent access granted through different credentials; a shared reference name (`secretKeyRef`, the same `${VAR}` on both sides) is not compared. Endpoint matching is hostname-based; aliases, CNAMEs and bare IPs can hide sharing, and two different hostnames can resolve to the same database. Classification is token-based, so a badly named environment can land in unknown - which is why unknown items are still judged and reported rather than ignored. YAML merge keys and alias values are not evaluated; they surface as REVIEW findings (a value written after an anchor, `&name value`, is read). Helm templating and Terraform variables are not evaluated. testreach does not verify egress policy or logging in the live cloud, never executes scanned code, and makes no network calls. It cannot say anything about the December 2026 Google incident beyond the public disclosure.

## Security note

Credential values are SHA-256 fingerprinted and truncated at extraction time. The raw value is never stored on an item, printed, logged, or written to a receipt - a test proves no secret value appears in any output surface. If testreach finds a shared credential in your repo, rotate it: it was committed, and fingerprinting does not un-commit it.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md). MIT, see [LICENSE](LICENSE).
