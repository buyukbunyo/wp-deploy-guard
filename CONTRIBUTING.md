# Contributing

Bug reports, reproducible examples and focused pull requests are welcome. Please use synthetic files rather than customer websites, credentials, real backups or private reports.

1. Fork and clone the project.
2. Create a branch for one change.
3. Run `python -m pip install .` and `python -m unittest discover -s tests -v`.
4. Add a regression test for behavior changes, and update documentation when needed.
5. Open a pull request describing the issue, implementation, tests and any limitations.

Keep the core read-only, dependency-light and deterministic. Do not add automatic deployment or deletion behavior to the audit command. Respect the project's MIT license and only contribute material you are entitled to share.
