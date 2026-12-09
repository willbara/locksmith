"""Short-lived OS lock for the revision check + key-store replacement."""
import os
from contextlib import contextmanager

from .errors import LocksmithError


@contextmanager
def locked(directory):
    with open(directory / '.keys.lock', 'a+b') as f:
        try:
            if os.name == 'nt':
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            raise LocksmithError('Another process is updating keys. Try again.') from e
        yield  # closing releases the OS lock even on failure/process termination
