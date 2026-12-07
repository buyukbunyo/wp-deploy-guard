# WP Deploy Guard

<img src="docs/logo.svg" alt="WP Deploy Guard shield" width="88">

## Product overview

WP Deploy Guard is a lightweight, read-only CLI for comparing the code files in two local WordPress installations or deployment snapshots. It helps developers catch unexpected changes, missing files and deployment drift using SHA-256 hashes rather than timestamps.

WordPress projects often move between a local development environment, staging and production. Comparing file counts or timestamps alone can miss content changes. WP Deploy Guard provides a reproducible, reviewable inventory and a directional comparison without modifying either installation.

## Features

- SHA-256 file inventories, including byte size.
- Directional comparisons: missing on target, extra on target, modified and unchanged.
- Heuristic review priorities for core files, configuration and plugin/theme changes.
- Default exclusions for common secret-bearing files, database dumps, caches and uploads.
- Additional relative path glob exclusions; skipped paths and reasons are reported.
- JSON, Markdown and self-contained HTML output.
- Local-only operation: no network requests, credential collection or WordPress database access.
- Explicit nonzero exit codes for differences and incomplete scans.

## Installation

Clone the repository and install the package in a Python virtual environment.

```sh
git clone https://github.com/buyukbunyo/wp-deploy-guard.git
cd wp-deploy-guard
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install .
wp-deploy-guard --help
```

## Quick start

Run the synthetic demo from the repository root.

```sh
python examples/create_demo.py
wp-deploy-guard compare examples/demo/source examples/demo/target --format markdown
```

The demo creates synthetic fixture files and refuses to overwrite an existing demo directory. The comparison returns exit code 1 because the fixtures differ. View the [JSON sample](examples/sample-output/comparison.json), [Markdown sample](examples/sample-output/comparison.md), or [HTML sample](examples/sample-output/comparison.html).

## Example usage

```sh
wp-deploy-guard scan "./local-wordpress" > inventory.json
wp-deploy-guard compare "./local-wordpress" "./staging-snapshot" > differences.json
wp-deploy-guard compare "./local-wordpress" "./staging-snapshot" --format html > report.html
wp-deploy-guard compare "./local-wordpress" "./staging-snapshot" --format markdown > report.md
wp-deploy-guard compare "./local-wordpress" "./staging-snapshot" --exclude 'wp-content/languages/*'
```

Write output outside both scanned directories. On Windows PowerShell 5.1, pipe output to `Out-File -Encoding utf8 report.json` to save UTF-8.

The first argument is the expected source; the second is the target. A source-only file is missing on target; a target-only file is extra on target. Files with different hashes are modified even if their lengths are identical.

By default, each directory must contain `wp-admin`, `wp-includes`, `wp-content` and `wp-includes/version.php`. Use `--generic` to compare other local directory trees.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan completed, or comparison found no differences in the included scope. |
| 1 | Comparison found file differences in the included scope. |
| 2 | Scan failed, an unexpected special file/link was skipped, or arguments were invalid. |

## Supported platforms

WP Deploy Guard requires Python 3.10 or later and has no third-party runtime dependencies. The [CI workflow](.github/workflows/ci.yml) covers Windows, Linux and macOS with Python 3.10 and 3.13.

## Security and privacy

Use stable, trusted local snapshots and a read-only account where possible. Each root path must be free of symbolic links and junctions. On Windows, use a local drive letter. Ordinary reads may update filesystem access times.

The [scan policy](docs/scan-policy.md) describes which paths the scanner excludes. Reports include relative paths and hashes, so review them before sharing. See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## Limitations

WordPress markers identify the expected directory layout. The scanner checks file differences in the included scope, and the risk labels are review priorities. Assess the legitimacy of changes separately. Use stable snapshots because concurrent writes can produce inconsistent results. Version 0.1.0 excludes deployment, rollback, SSH and SFTP, database validation, malware detection, and official WordPress checksum verification.

## Contributing

```sh
python -m pip install .
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [ROADMAP.md](ROADMAP.md).

## License

MIT. See [LICENSE](LICENSE).
