# ChainScout 7-minute demo script

Use only training fixtures or code you are authorized to share. ChainScout is a triage prototype, not an audit.

1. **Scope (1 min):** Show the README, limitations, and repository commit.
2. **Risky fixture (2 min):** Scan `examples/intentionally_risky.sol`; show candidate matches for tx.origin, block.timestamp, and delegatecall.
3. **Safe-pattern fixture (1 min):** Scan `examples/safe_example.sol`. Explain that no configured matches do not prove security.
4. **Reports (1 min):** Export HTML, PDF, and JSON. Call each result a candidate until manually validated.
5. **Slither (1 min):** Demonstrate the optional local CLI only when Slither, compiler, imports, and dependencies are configured. Do not imply the public demo runs Slither.
6. **Next step (1 min):** Ask whether the developer wants help configuring a repeatable local static-analysis workflow.

Closing: "ChainScout helps organize static-analysis candidates. It does not provide an audit opinion or certify security. Have a qualified auditor assess production contracts and anything controlling funds."
