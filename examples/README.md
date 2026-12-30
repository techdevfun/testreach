# Examples

A clean, isolated tree: prod and staging definitions side by side, with
staging on its own database host, its own credential by reference, a
loopback-only published port, and pinned image tags.

```bash
testreach inventory --root examples
testreach check --root examples
```

Expected verdict: PASS (exit 0). To see the failure shapes, run
`testreach replay`, or copy this tree and point staging at
`db.prod.internal` - the check turns DENY and names the shared endpoint.
