# Changelog

## 0.1.0 - 2026-12-30

First release.

- `inventory` and `check` over docker-compose YAML, Kubernetes YAML
  (multi-doc), Terraform `.tf` (subset parser) and `.env` files, with
  prod / non-prod / unknown classification and printed evidence.
- DENY on shared credential fingerprints, shared endpoint hosts, public
  exposure with credentials or sensitive assets, and host networking or
  privileged mode with a prod edge. REVIEW on public exposure alone,
  plaintext secret-like values in non-prod, floating image tags, unknown
  environment with credentials, and unparseable files.
- Credential values are SHA-256 fingerprinted and truncated; values are
  never printed, logged or written to the receipt.
- `replay` demo (shared DENY, isolated PASS, public REVIEW), `explain`
  with sources and caveats, stdio MCP server, and a composite GitHub
  Action. Zero runtime dependencies, Node.js 20 or newer.
- Hardened against false PASS after an independent review round:
  `non-prod` / `preprod` / `uat` and friends classify as non-prod,
  `prod2` / `prd` as prod; unknown items are judged like non-prod and
  conflicting tokens or an empty scan are REVIEW; ingress `- host:`
  list form, single `"8080"` port publishes, `export KEY=value`,
  `DB_PASS` / `MYSQL_PWD` keys, single-label / trailing-dot /
  underscore hostnames, block-scalar bodies, flow-style environment
  mappings, anchored values, `*.env` and `*.tfvars` files are all
  read; symlinked trees, merge keys and alias values are REVIEW
  findings instead of silent skips.
