# Contributing

Thanks for helping. testreach is deliberately narrow: it judges the
edges between non-prod and prod definitions, offline, with zero runtime
dependencies. Changes that keep that shape are welcome.

## Setup

Requires Node.js 20 or newer.

```bash
npm ci --ignore-scripts --no-audit --no-fund
npm run build
npm test
npm run preflight
```

## Ground rules

- No runtime dependencies. Dev dependencies stay limited to TypeScript
  and Node types.
- Never print, log or receipt a credential value. Fingerprints are
  truncated SHA-256, and a test proves no secret value appears in any
  output. Keep it that way.
- Unparseable files are findings, never silent skips.
- Output is deterministic: sorted, no timestamps in receipts.
- A new rule needs a test for the DENY or REVIEW shape and a test that
  the isolated shape still passes.
- Do not paste real credentials into issues, tests or examples. Use
  obviously fake values.

## Pull requests

Keep them small, describe the reachability shape you are adding or
fixing, and make sure `npm test` and `npm run preflight` pass.
