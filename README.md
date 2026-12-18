# ChainScout

A dependency-free Python CLI that scans Solidity source for selected security-review patterns.

## Status and limitations
Early educational prototype. It reports review candidates, not confirmed vulnerabilities. Regex-based scanning cannot understand Solidity control flow, inheritance, modifiers, storage layout, compiler behavior, or cross-contract interactions. A clean scan does not establish that a contract is secure. Findings may be false positives.

## Run
Requires Python 3.10+; no third-party packages.

```bash
python chainscout.py ./contracts
python chainscout.py ./contracts --json
python -m unittest discover -s tests -v
```

Pass a Solidity file or a directory (searched recursively).

## Checks
- CS001: tx.origin in authorization contexts
- CS002: low-level call return-value review
- CS003: delegatecall target and storage review
- CS004: block.timestamp use
- CS005: selfdestruct use
- CS006: external call/reentrancy review

Some checks overlap intentionally. Manually validate every finding against the full contract and threat model.

## Safe workflow
Only assess source code you own or are explicitly authorized to review. Pin the compiler version, reproduce builds, use established tools such as Slither, and follow the target's written disclosure policy.

## Disclaimer
ChainScout is not an auditor, exploit tool, or guarantee of security. No earnings are guaranteed.
