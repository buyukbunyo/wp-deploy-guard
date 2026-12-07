"""Local, read-only scanning and comparison. No WordPress or network access."""
from dataclasses import asdict, dataclass
from fnmatch import fnmatchcase
import hashlib
import os
from pathlib import Path
import stat


class AuditError(Exception):
    """An incomplete or unsafe scan cannot be reported as clean."""


@dataclass(frozen=True)
class Entry:
    size: int
    sha256: str


@dataclass(frozen=True)
class Inventory:
    files: dict[str, Entry]
    skipped: list[dict[str, str]]
    scope: str
    excludes: tuple[str, ...]


# Compare code rather than environment-specific secrets, generated data or media.
PRIVATE_NAMES = {"wp-config.php", "wp-config-local.php", "wp-config-extra.php", ".htpasswd", ".git", ".svn", ".hg", "auth.json", "credentials.json", "debug.log", "error_log"}
PRIVATE_SUFFIXES = (".sql", ".sql.gz", ".sql.zip", ".sqlite", ".sqlite3", ".db", ".pem", ".key", ".p12", ".pfx", ".bak", ".log")
VOLATILE = {"wp-content/uploads", "wp-content/cache", "wp-content/upgrade", "wp-content/upgrade-temp-backup", "wp-content/backups", "wp-content/ai1wm-backups", "wp-content/updraft", "wp-content/wflogs"}


def exclusion(path: str, patterns: tuple[str, ...]) -> str | None:
    low = path.casefold()
    name = low.rsplit("/", 1)[-1]
    if name in PRIVATE_NAMES or name == ".env" or name.startswith(".env.") or name.endswith(PRIVATE_SUFFIXES):
        return "protected-name"
    if any(low == p or low.startswith(p + "/") for p in VOLATILE):
        return "volatile-path"
    if any(fnmatchcase(path, p) for p in patterns):
        return "custom-exclude"
    return None


def _unsafe_link(s: os.stat_result) -> bool:
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _check_local_root(base: Path) -> None:
    if os.name == "nt":
        from ctypes import windll

        drive = base.drive.removeprefix("\\\\?\\")
        if len(drive) != 2 or drive[1] != ":":
            raise AuditError("Root must use a local drive letter")
        if windll.kernel32.GetDriveTypeW(f"{drive}\\") == 4:  # DRIVE_REMOTE
            raise AuditError("Root must use a local drive")

    for path in (*reversed(base.parents), base):
        info = path.lstat()
        if _unsafe_link(info) or not stat.S_ISDIR(info.st_mode):
            raise AuditError("Root and its parents must be real directories without links or reparse points")


def _signature(s: os.stat_result, *, compare_path_and_handle: bool = False) -> tuple[int, ...]:
    timestamp = s.st_ctime_ns
    if compare_path_and_handle and os.name == "nt":
        # Windows path and handle stats can disagree on ctime. Python 3.12+ exposes creation time separately.
        timestamp = getattr(s, "st_birthtime_ns", timestamp)
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, timestamp)


def _digest(path: Path, before: os.stat_result) -> Entry:
    if os.name == "nt":
        # Windows DirEntry.stat lacks the device and inode used to verify the open file.
        before = path.lstat()
        if _unsafe_link(before) or not stat.S_ISREG(before.st_mode):
            raise AuditError("File changed before hashing")
    expected = _signature(before, compare_path_and_handle=True)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or _signature(opened, compare_path_and_handle=True) != expected:
            raise AuditError("File changed before hashing")
        digest = hashlib.sha256()
        while block := stream.read(1024 * 1024):
            digest.update(block)
        after = os.fstat(stream.fileno())
    final = path.lstat()
    if _unsafe_link(final) or _signature(opened) != _signature(after) or _signature(before) != _signature(final):
        raise AuditError("File changed during hashing")
    return Entry(before.st_size, digest.hexdigest())


def scan(root: str | Path, *, excludes: tuple[str, ...] = (), require_wordpress: bool = True) -> Inventory:
    base = Path(root).absolute()
    try:
        _check_local_root(base)
        if require_wordpress:
            for name, kind in (("wp-admin", stat.S_ISDIR), ("wp-includes", stat.S_ISDIR), ("wp-content", stat.S_ISDIR), ("wp-includes/version.php", stat.S_ISREG)):
                try:
                    info = (base / name).lstat()
                except OSError as e:
                    raise AuditError(f"Missing WordPress marker: {name}") from e
                if _unsafe_link(info) or not kind(info.st_mode):
                    raise AuditError(f"Invalid WordPress marker: {name}")
        files: dict[str, Entry] = {}
        skipped: list[dict[str, str]] = []

        def visit(folder: Path, prefix: str = "") -> None:
            try:
                with os.scandir(folder) as listing:
                    children = sorted(listing, key=lambda e: e.name)
            except OSError as e:
                raise AuditError(f"Cannot list directory {prefix.rstrip('/') or '.'!a}: {type(e).__name__}") from e
            for child in children:
                rel = f"{prefix}{child.name}"
                reason = exclusion(rel, excludes)
                if reason:
                    skipped.append({"path": rel, "reason": reason})
                    continue
                path = Path(child.path)
                try:
                    info = child.stat(follow_symlinks=False)
                    if _unsafe_link(info):
                        skipped.append({"path": rel, "reason": "link-or-reparse-point"})
                        continue
                    if stat.S_ISREG(info.st_mode):
                        files[rel] = _digest(path, info)
                        continue
                except (OSError, AuditError) as e:
                    reason = str(e) if isinstance(e, AuditError) else type(e).__name__
                    raise AuditError(f"Scan failed at {rel!a}: {reason}") from e
                if stat.S_ISDIR(info.st_mode):
                    visit(path, rel + "/")
                else:
                    skipped.append({"path": rel, "reason": "special-file"})

        visit(base)
        return Inventory(files, skipped, "wordpress" if require_wordpress else "generic", excludes)
    except OSError as e:
        raise AuditError(f"Cannot scan directory: {type(e).__name__}") from e


def risk(path: str) -> str:
    p = path.casefold()
    if p.startswith(("wp-admin/", "wp-includes/", "wp-content/mu-plugins/")) or p in {".htaccess", "web.config", ".user.ini"} or ("/" not in p and p.endswith(".php")):
        return "high"
    if p.startswith(("wp-content/plugins/", "wp-content/themes/")) or p.endswith((".php", ".js")):
        return "review"
    return "normal"


def inventory_report(inv: Inventory) -> dict:
    return {"schema_version": 1, "kind": "inventory", "scope": inv.scope, "custom_excludes": list(inv.excludes), "file_count": len(inv.files), "skipped": inv.skipped, "files": {p: asdict(e) for p, e in sorted(inv.files.items())}}


def compare(source: Inventory, target: Inventory) -> dict:
    if (source.scope, source.excludes) != (target.scope, target.excludes):
        raise AuditError("Inventories use different scan policies")
    a, b = source.files, target.files
    changes = []
    counts = {"missing_on_target": 0, "extra_on_target": 0, "modified": 0, "unchanged": 0}
    for p in sorted(a.keys() | b.keys()):
        left, right = a.get(p), b.get(p)
        status = "extra_on_target" if left is None else "missing_on_target" if right is None else "modified" if left != right else "unchanged"
        counts[status] += 1
        if status != "unchanged":
            changes.append({"path": p, "status": status, "risk": risk(p), "source": asdict(left) if left else None, "target": asdict(right) if right else None})
    unexpected = any(s["reason"] in {"link-or-reparse-point", "special-file"} for inv in (source, target) for s in inv.skipped)
    return {"schema_version": 1, "kind": "comparison", "scope": source.scope, "custom_excludes": list(source.excludes), "summary": counts, "unexpected_skips": unexpected, "source_skipped": source.skipped, "target_skipped": target.skipped, "changes": changes}
