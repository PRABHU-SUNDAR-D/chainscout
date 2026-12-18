# Client Intake Checklist

ChainScout is currently a triage assistant, not a substitute for a qualified independent audit.

## Authorization and scope
- [ ] Client authority to commission the review confirmed.
- [ ] Written permission to access and assess the repository obtained.
- [ ] Exact repository URL and commit hash recorded.
- [ ] In-scope contracts, branches, dependencies, and deployed addresses listed.
- [ ] Exclusions and prohibited testing activities documented.
- [ ] Deadline, communication channel, and report recipient agreed.

## Technical context
- [ ] Solidity compiler version and optimizer settings recorded.
- [ ] Reproducible build instructions received.
- [ ] Chain/network and deployment configuration documented.
- [ ] Proxy, upgrade, library, and external-call architecture identified.
- [ ] Threat model, privileged roles, and trust assumptions discussed.
- [ ] Tests and known issues supplied.

## Review workflow
1. Freeze the authorized commit and record its hash.
2. Reproduce the build in an isolated environment.
3. Run ChainScout and, where available, Slither.
4. Manually validate every candidate against the complete code path.
5. Distinguish confirmed issues, design concerns, and unverified candidates.
6. Agree remediation and retest scope before follow-up work.

## Deliverables
- Executive summary and scope.
- Methodology, tools, versions, and limitations.
- Finding title, severity rationale, affected file/line, evidence, impact, and remediation.
- Explicit exclusions and unresolved risks.
- Retest status.

## Commercial safeguards
Do not promise a clean bill of health or guaranteed security. Do not advertise ChainScout-only output as a professional audit. Agree fees, payment milestones, confidentiality, ownership, and liability in writing. Do not begin before authorization and scope are clear.
