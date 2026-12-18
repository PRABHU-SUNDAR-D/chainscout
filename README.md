# ChainScout

A Python Solidity security triage prototype with a CLI, optional Slither integration, HTML/JSON/PDF reports, and a Streamlit upload interface.

## Run locally
```bash
python -m venv .venv
python -m pip install -r requirements.txt
streamlit run app.py
```
Upload .sol files or a ZIP containing Solidity files. Download HTML, PDF and JSON reports. Limits: 200 Solidity files, 1 MB per source file, 10 MB combined upload.

## Public demo
Live demo: https://chainscout-7dw9.onrender.com

Do not upload confidential client source to this public demo. Use a secured private deployment for client work and obtain written authorization.

## CLI
```bash
python chainscout.py ./contracts
python chainscout.py ./contracts --json
python chainscout.py ./contracts --html reports/security-report.html
python chainscout.py ./contracts --slither --html reports/full-report.html
python -m unittest discover -s tests -v
```
Optional Slither: install with `pip install slither-analyzer` and configure the Solidity build environment. Slither is not bundled into the public demo.

## Limitations and safe use
Built-in rules are regex heuristics, not semantic analysis. They do not understand control flow, inheritance, modifiers, storage layout, compiler behavior, or cross-contract interactions. Findings may be false positives or missed vulnerabilities. A clean report is not proof of security. Validate every candidate manually. Only assess code you own or are explicitly authorized to review. ChainScout is not a professional audit, certification, or guarantee of income. Never submit private keys, seed phrases, API tokens, or client source without permission.
