# Scan policy

The scanner enumerates regular files in local directories and reads them in 1 MiB blocks to compute SHA-256. It does not intentionally write to the scanned tree, execute PHP, connect to a server or read database records. It detects some concurrent file changes by comparing metadata before, during and after reading; it cannot provide a transactional filesystem snapshot.

Default protected names include `wp-config.php`, `wp-config-local.php`, `wp-config-extra.php`, `.env` and `.env.*`, `.htpasswd`, `.git`, `.svn`, `.hg`, `auth.json`, `credentials.json`, `debug.log`, and `error_log`. Common database, key, backup and log suffixes are excluded. Under `wp-content`, uploads, cache, upgrade, upgrade-temp-backup, backups, ai1wm-backups, updraft and wflogs are excluded. These rules are case-insensitive and intentionally conservative. They do not guarantee that all secret material is excluded.

Custom `--exclude` patterns use Python fnmatchcase against slash-separated relative paths. A matching directory is pruned; `*` can match slash characters. The same custom rules apply to both trees. The report lists skipped paths and the reason, not the contents. Within the included scope, links, Windows reparse points and special files are skipped and cause an incomplete-status exit code. Unreadable included paths abort the scan.

Each root and its parent directories must be free of symbolic links and Windows reparse points such as junctions. On Windows, use a local drive letter. UNC paths and drives mapped to network shares are rejected. Use local storage for snapshots on every platform.

Risk labels are heuristic: high (WordPress core, must-use plugins, root PHP and selected server configuration files), review (plugin/theme files and PHP/JS), normal (other files). They are not vulnerability findings and do not determine whether to deploy.

Do not scan directories actively modified by other processes. The scanner is not a sandbox and cannot guarantee confinement against hostile filesystem races or unusual filesystem semantics. Use a trusted local snapshot and least privilege. Reports contain filenames and hashes, so keep them private unless reviewed.
