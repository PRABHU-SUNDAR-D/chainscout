# ChainScout

A Python CLI for Solidity security triage with built-in pattern checks, optional Slither integration, and JSON/HTML reports.

## Status and limitations
Early-stage review assistant, not an auditor. Built-in checks are regex heuristics and cannot understand control flow, inheritance, modifiers, storage layout, compiler behavior, or cross-contract interactions. Findings may be false positives or missed issues. A clean scan does not prove security.

## Requirements
- Python 3.10+
- No third-party packages for built-in checks and HTML reports
- Optional Slither: pip install slither-analyzer plus a configured Solidity toolchain

## Usage
- python chainscout.py ./contracts
- python chainscout.py ./contracts --json
- python chainscout.py ./contracts --html reports/security-report.html
- python chainscout.py ./contracts --slither --html reports/full-report.html
- python -m unittest discover -s tests -v

For best Slither results, pass a project directory with build configuration. Slither must be available on PATH. ChainScout normalizes detector results; validate using Slither documentation.

Exit codes: 0 no configured findings; 1 findings reported; 2 requested analysis tool failed. These are workflow signals, not security verdicts.

## Built-in checks
| Rule | Severity | Topic |
|---|---|---|
| CS001 | High | tx.origin |
| CS002 | Medium | Low-level call return handling |
| CS003 | High | delegatecall target and storage |
| CS004 | Medium | block.timestamp |
| CS005 | High | selfdestruct |
| CS006 | Medium | External calls / reentrancy review |
| CS007 | Medium | Inline assembly |
| CS008 | Medium | blockhash |
| CS009 | Medium | tx.gasprice |
| CS010 | Low | Legacy block.difficulty |

Some checks overlap intentionally. Validate each finding against the complete contract, compiler version, and threat model.

## Safe workflow
1. Only assess code you own or are explicitly authorized to review.
2. Pin compiler version and reproduce the build.
3. Run ChainScout and a mature tool such as Slither.
4. Manually validate findings and document impact, likelihood, and remediation.
5. Follow the target's written disclosure policy before testing a live deployment.

## Disclaimer
ChainScout is not an exploit tool, does not guarantee security, and does not guarantee income. Do not probe systems without explicit authorization.
