# Contributing

## Development setup

```bash
python -m venv .venv
python -m pip install -e .
python -m unittest discover -s tests -v
```

Optional Slither integration:

```bash
python -m pip install -e ".[slither]"
```

Slither also needs a compatible Solidity compiler/build environment.

## Pull requests
- Keep changes focused and explain the security rationale.
- Add regression tests for new rules and false-positive cases.
- Preserve source line numbers when masking comments and strings.
- Escape untrusted source text in generated reports.
- Never describe a heuristic finding as a confirmed vulnerability.
- Run the full test suite before opening a pull request.

Never include private keys, seed phrases, API tokens, or real client source without permission.
