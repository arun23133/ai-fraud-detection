# Contributing

Stdlib-only Python project — please keep runtime dependencies at zero.

1. Fork, branch, add your rule/feature **with tests** (rules are pure functions in `fraud_engine/rules.py`).
2. Run `python -m unittest discover -s tests -v` — all tests must pass.
3. Every rule must return an explainable `detail` string; unexplained points will not be merged.
4. Never commit real transaction/customer data; demo data must be labelled fictional.
