# ChainScout: First-Customer Playbook

## What we can honestly sell today

ChainScout is an early-stage Solidity triage tool. It runs ten heuristic checks and can produce HTML, PDF, and JSON output. Its Slither adapter is available in the Python CLI when Slither and a compatible Solidity build environment are installed.

**Do not sell this as a smart-contract audit, penetration test, certification, or guarantee that code is safe.** The public Streamlit demo currently runs the built-in heuristic checks only; it does not run Slither. No paid security review should be delivered until the reviewer can reproduce builds, validate findings manually, and explain the tool's limitations.

A suitable initial offer is a **static-analysis setup and findings-triage pilot** for a developer who already owns the code:
- Configure a repeatable local scan workflow for an authorized Solidity repository.
- Run the built-in checks and, where the project builds correctly, Slither.
- Deduplicate and explain candidate findings.
- Deliver the tool output plus a clearly labelled triage note.
- Refer security-critical validation and any audit opinion to an experienced Solidity auditor.

## First customer segment

Start with small Web3 development studios, independent Solidity developers, hackathon teams, and early-stage dApp founders who need help organizing static-analysis output. Avoid protocols holding substantial user funds until qualified audit capability and professional review are in place.

## Customer acquisition steps

1. Build a reproducible demo using only intentionally vulnerable sample contracts or public code with permission.
2. Publish a short technical walkthrough: input, commands, candidate findings, false-positive checks, and sample PDF.
3. Make a list of 30 relevant developers or small studios. Personalize each message; do not mass-spam.
4. Offer a short, no-cost demonstration on a public sample or code the owner explicitly authorizes.
5. Ask for a 15-minute discovery call. Confirm ownership, scope, commit hash, compiler version, deadline, and exclusions before accepting any source.
6. For a first paid pilot, agree a small fixed scope and fee in writing. Do not guarantee findings or security.
7. Request permission before using any customer name, quote, result, or logo as a case study.

## Suggested pilot pricing experiment (not market-verified)

These are test prices to validate willingness to pay, not established market rates:
- Tool setup / reproducible static-analysis workflow: ₹1,500–₹3,000.
- Scanner-output triage for a small, owner-authorized repository: ₹2,500–₹5,000.
- Larger or build-complex projects: quote only after reviewing scope; decline work beyond current competence or bring in a qualified reviewer.

Do not charge for, or represent, an independent security audit. If the client expects an audit opinion, exploit validation, or assurance over contracts controlling funds, refer the engagement to a qualified auditor.

## Outreach message

Hi [Name] — I’m building ChainScout, a small Solidity static-analysis and findings-triage workflow. It combines lightweight source checks with optional Slither output and produces a structured report. It is not an audit or security certification.

If you maintain a Solidity project, would a short demo on a public sample or a commit you explicitly authorize be useful? I can show the workflow, the candidate findings, and how false positives are separated from issues needing manual review.

## Discovery questions

- Do you own or have written authority to share this repository?
- Which commit and contracts are in scope?
- Which Solidity compiler version and build system are used?
- Are dependencies, remappings, and tests reproducible?
- Is this for developer feedback, pre-audit cleanup, or a formal audit? Decline or refer formal audit work.
- What is explicitly out of scope, and when is the result needed?

## Conversion and delivery

- Never accept seed phrases, private keys, wallet credentials, API tokens, or production secrets.
- Do not ask clients to upload confidential code to the public demo.
- Use an access-controlled private workspace and delete working copies according to a written retention policy.
- Freeze the exact commit hash and record tool versions.
- Manually validate every report item before calling it a confirmed vulnerability.
- Label unverified scanner output as a candidate, not a finding.
- Agree scope, fee, delivery date, confidentiality, payment terms, and limitations in writing before starting.
- Do not publish testimonials or client details without explicit written consent.

## Weekly sales activity target

- 10 carefully personalized contacts per weekday.
- 2 technical demo posts per week.
- 3 follow-ups per working day, only where appropriate.
- 2 discovery calls per week as a target, not a guarantee.
- Track contacts, replies, calls, scoped proposals, paid pilots, delivery time, and repeat requests.

Measure actual conversion before changing prices. Do not spend on ads or paid hosting until a paying customer validates demand.
