# ChainScout Static-Analysis Setup and Triage — Scope Sheet

## Service description

A limited developer-support engagement to configure and run static-analysis tools on Solidity source code that the client owns or is explicitly authorized to share. The output is a list of automated candidates and a triage explanation. This is not an independent smart-contract security audit.

## Required before work

- Written authorization from the code owner.
- Repository URL or secure transfer method, exact commit hash, and scope list.
- Compiler version, optimizer settings, build instructions, dependency/remapping information.
- Client contact and report recipient.
- Agreed deadline, fee, confidentiality, data-retention period, and exclusions.

## Included only when agreed

- Reproducible local setup.
- ChainScout heuristic scan.
- Optional Slither static analysis when the project build environment supports it.
- Deduplication and explanation of scanner candidates.
- HTML/PDF/JSON scanner output and a triage note.
- One clarification round.

## Explicit exclusions

- Formal audit opinion or certification.
- Guarantee that all vulnerabilities will be found or that the contracts are secure.
- Live-chain testing, transaction signing, fund movement, exploit execution, or production access.
- Economic/game-theory review, formal verification, fuzzing, invariant testing, or manual line-by-line audit unless separately scoped and performed by a suitably qualified reviewer.
- Remediation implementation unless separately agreed.

## Acceptance criteria

The deliverable identifies the repository and commit hash, scope, tool versions, commands, candidate results, known limitations, and unreviewed areas. A candidate is not described as a confirmed vulnerability until manually validated. A clean scanner report is never described as proof of security.

## Change control

Any new repository, commit, contract, chain, build system, or test requirement outside the agreed scope requires written approval and a revised fee/timeline.
