# Contributing

Useful contributions:

- Script rules for other agencies' published "we will never" statements, each with the agency's own sentence and a link to the page.
- Portal hostnames for the reviewed list in `src/govverify/data/agencies.toml`, with the registry row that shows who registered them.
- Parser cases where gov-verify reads a URL differently from a current browser, with the browser and version.

Code changes:

- `ruff check .`, `ruff format --check .`, `python scripts/check.py`, `mypy` and `pytest -q` must pass.
- No network calls, and never to a suspect site.
- Never commit the registry CSVs or their security contact column.
- Synthetic data only in tests and examples. Fake domains use `.example`, `.test`, `.invalid`, `example.com` or `example.org`. Never commit a real customer, case or live scam domain.
