# ChainScout

A Python Solidity static-analysis triage prototype with ten lightweight source checks, optional Slither integration, HTML/JSON/PDF reports, and a Streamlit interface.

## Run locally
```bash
python -m venv .venv
python -m pip install -r requirements.txt
streamlit run app.py
```

## Optional Slither setup
Slither is intentionally not installed in the public demo by default. To use it locally:
```bash
python -m pip install -r requirements-slither.txt
slither --version
```
Install/configure the Solidity compiler version required by your project (for example with solc-select), and ensure project dependencies/remappings are available. Then use the app's Slither checkbox or:
```bash
python chainscout.py ./your-project --slither --html report.html
```
A folder/project scan may fail when imports, compiler versions, remappings or build tooling are missing. The Streamlit uploader extracts Solidity files only; it does not reproduce Hardhat/Foundry dependency environments. Use a secured local environment for full project analysis.

## Reports and limits
Upload .sol files or a ZIP containing Solidity files. Download HTML, PDF and JSON reports. Limits: 200 Solidity files, 1 MB per source file, 10 MB combined upload, and a 120-second Slither process timeout.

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

## Commercial limitations and safe use
Built-in rules are regex heuristics, not semantic analysis. Slither is a static-analysis tool, not a substitute for manual review. Findings may be false positives or missed vulnerabilities. A clean report is not proof of security. Validate every candidate manually. Only assess code you own or are explicitly authorized to review. ChainScout is not a professional audit, certification, or guarantee of income. Never submit private keys, seed phrases, API tokens, or client source without permission.
