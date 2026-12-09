"""Temporary plaintext files, recorded so a crash cannot leave them behind.

Decryption writes plaintext to hidden temporary paths in the output folder before
moving it into place. Errors remove them, but a killed process (OOM killer, power
cut, logout) cannot. Each path is recorded in a journal before it is created and
forgotten once it is gone; on the next start, anything still listed is shredded.

The journal is off until ``enable`` is called, so library use and tests never
touch a config folder. Only paths named like Locksmith's own temporary files are
ever removed, so an altered journal cannot be used to delete anything else.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .errors import LocksmithError

# .locksmith-<12 hex>.part (a file), .locksmith-<12 hex> (a staging folder), .locksmith-<12 hex>.tar
_TEMP_NAME = re.compile(r"\.locksmith-[0-9a-f]{12}(\.part|\.tar)?")

_lock = threading.RLock()
_active: set[str] = set()
_journal: Path | None = None


def enable(journal: Path):
    global _journal
    _journal = Path(journal)


def _read() -> list:
    try:
        raw = _journal.read_bytes()
    except FileNotFoundError:
        return []
    try:
        entries = json.loads(raw)
    except (ValueError, RecursionError):
        entries = None
    if not isinstance(entries, list):
        # Its paths can't be read, so it can't be acted on; refusing every later decryption wouldn't
        # change that. Keep a copy for inspection and start a new one, never overwriting the old.
        from .keys import write_secret_file
        write_secret_file(_journal.with_name(f"{_journal.name}.unreadable-{secrets.token_hex(4)}"), raw)
        _journal.unlink()
        return []
    return entries


def _write(entries: list[str]):
    from .keys import write_secret_file
    if entries:
        write_secret_file(_journal, json.dumps(entries))
    else:
        _journal.unlink(missing_ok=True)


def _update(change):
    if _journal is None:
        return
    with _lock:
        _write(change(_read()))


@contextmanager
def tracked(path: Path) -> Iterator[Path]:
    """Record ``path`` for the duration of the block. Enter before creating it."""
    if _journal is None:
        yield path
        return
    path = Path(path).absolute()
    parent = path.parent.stat()
    entry = [str(path), parent.st_dev, parent.st_ino]
    with _lock:
        if str(path) in _active or os.path.lexists(path):
            raise FileExistsError(str(path))
        _update(lambda entries: [*entries, entry])
        _active.add(str(path))
    try:
        yield path
    finally:
        with _lock:
            _active.discard(str(path))
            if _absent(path, entry):
                _forget(entry)


def _forget(entry):
    _update(lambda entries: [e for e in entries if e != entry])


def _same_parent(path, entry):
    try:
        st = path.parent.stat()
    except OSError:
        return False
    return isinstance(entry, str) or [st.st_dev, st.st_ino] == entry[1:]


def _absent(path, entry):
    try:
        path.lstat()
    except FileNotFoundError:
        return _same_parent(path, entry)
    except OSError:
        pass
    return False


# Plaintext that a failed or cancelled run leaves is overwritten before it is deleted when
# there is at most this much of it, so the user isn't kept waiting long after cancelling.
SHRED_LIMIT = 1 << 30


def _size(path: Path) -> int:
    if not path.is_dir() or path.is_symlink():
        return path.lstat().st_size
    return sum(os.lstat(os.path.join(root, name)).st_size
               for root, _, names in os.walk(path) for name in names)


def discard(path: Path, always_shred: bool = False):
    """Remove temporary plaintext (a file or a folder): shredded first (best effort) when it
    holds at most SHRED_LIMIT bytes, or ``always_shred``, then deleted. Never raises OSError."""
    from .tools import shred
    path = Path(path)
    try:
        if not os.path.lexists(path):
            return
        if always_shred or _size(path) <= SHRED_LIMIT:
            shred(path)
            return
    except (OSError, LocksmithError):
        pass   # shredding is best effort; removing the plaintext is what matters
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def clean_leftovers() -> int:
    """Shred temporary files a previous run left behind. Returns how many were removed."""
    if _journal is None:
        return 0
    with _lock:
        active = _active.copy()
        entries = _read()
    removed = 0
    for entry in entries:
        if not (isinstance(entry, str) or (isinstance(entry, list) and len(entry) == 3
                                          and isinstance(entry[0], str))):
            continue
        path = Path(entry if isinstance(entry, str) else entry[0])
        if str(path) in active:
            continue
        if not _TEMP_NAME.fullmatch(path.name) or not path.is_absolute():
            _forget(entry)
            continue
        if not _same_parent(path, entry):
            continue
        existed = os.path.lexists(path)
        discard(path, always_shred=True)
        if _absent(path, entry) and (existed or not isinstance(entry, str)):
            _forget(entry)
            removed += existed
    return removed
