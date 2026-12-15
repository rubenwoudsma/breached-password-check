# Reporting and release-tool tests

These files contain regression tests, not saved reports. Each test creates temporary sample inputs and checks the tools in `.github/scripts/`:

| Test module | Coverage |
| --- | --- |
| `test_ci_report.py` | Fresh run/profile identity, stable and pre-release matrix aggregation, installed-version verification, debug-capture proof and unreviewed diagnostics, failures, missing evidence, JUnit parsing and native Actions summaries |
| `test_github_release.py` | Changelog extraction, exact package verification, checksums, tag identity, draft recovery and publication boundaries |
| `test_svn_report.py` | ZIP/trunk/tag/asset parity, path validation, read-only preview evidence and failed/incomplete upload reporting |

The fixed **9.8.7** version is deliberately fictional. GitHub and SVN operations are mocked here, and temporary files are cleaned up after each test.

Run the suite from the repository root:

```sh
python3 -m unittest discover -s tests/reporting -v
```
