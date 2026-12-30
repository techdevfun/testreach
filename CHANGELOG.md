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
