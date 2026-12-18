# Static-Analysis Setup & Findings-Triage Pilot

**Provider:** ChainScout (early-stage developer-support service)  
**Client:** [Client / organization]  
**Date:** [Date]  
**Repository / commit:** [Authorized repository and exact commit hash]  
**Scope:** [Named Solidity contracts and directories]

## Purpose
Configure and run a repeatable source-analysis workflow on code the client owns or is explicitly authorized to share. Deliver automated review candidates and a concise explanation of items requiring manual validation.

## Included
- Confirm build instructions, compiler version, and dependency setup.
- Run ChainScout heuristic checks.
- Run Slither only if the project builds reproducibly.
- Deduplicate and explain candidate findings.
- Deliver HTML/PDF/JSON tool output and a short triage note.
- One clarification round.

## Excluded
This is not a security audit, penetration test, formal verification, certification, or guarantee of security. No exploit execution, live-chain interaction, production access, transaction signing, or remediation implementation is included. A qualified independent auditor must assess security-critical contracts and any requested audit opinion.

## Client responsibilities
Provide written authorization, exact scope and commit, compiler/build configuration, dependency information, known issues, and a secure transfer route. Do not send private keys, seed phrases, wallet credentials, or unrelated production secrets.

## Commercial terms
- Delivery date: [Date]
- Pilot fee: ₹[Agreed amount]
- Payment terms: [Agreed milestone / due date]
- Confidentiality and retention: [Agreed terms]
- Exclusions / assumptions: [List]

Work begins only after both parties approve the scope, fee, authorization, and data-handling terms in writing.

## Acceptance
Deliverables identify the commit, scope, tools and versions, commands, candidate results, limitations, and unreviewed areas. Automated candidates are not represented as confirmed vulnerabilities unless separately validated by a qualified reviewer.
