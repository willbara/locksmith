"""What Share hands to other apps: a private, stable copy of an encrypted file, checked before it leaves.

An output Encrypt wrote in this session has a receipt, and its copy must match it byte for byte. Any other
file must have the structure of an encrypted file from its first byte to its last (``check_structure``):
a recognizable header alone says nothing about what follows it."""
import hashlib
import os
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path

from .errors import CancelledError, LocksmithError
from .osutil import open_new

_receipts = OrderedDict()
_lock = threading.Lock()


class Receipt:
    def __init__(self):
        self.digest = hashlib.sha256()
        self.size = 0

    def update(self, block):
        self.digest.update(block)
        self.size += len(block)

    def writer(self, out):
        receipt = self

        class Sink:
            def write(self, block):
                n = out.write(block)
                if n != len(block):
                    raise OSError('Incomplete ciphertext write')
                receipt.update(block)
                return n
        return Sink()

    def remember(self, path):
        with _lock:
            key = Path(path).absolute()
            _receipts[key] = self.size, self.digest.digest()
            _receipts.move_to_end(key)
            if len(_receipts) > 256:
                _receipts.popitem(last=False)


def known(path):
    with _lock:
        return Path(path).absolute() in _receipts


def check_structure(path, cancel=None):
    """Raise LocksmithError unless all of ``path`` is one encrypted Locksmith or age file, binary or armored:
    a valid header, then ciphertext to the very end, and for armor nothing but whitespace around the block.
    Without a key this can't show the ciphertext is authentic, only that no part of the file is outside it.
    A binary age payload is a run of fixed-size chunks, so bytes appended to one or cut from it usually still
    fit its format: for binary age files only the header and the payload's length are checked."""
    from . import age, engine
    from .ciphers import SUITES
    from .errors import CorruptedError
    from .tools import encrypted_kind, open_regular
    with open_regular(Path(path)) as f:
        kind = encrypted_kind(f.read(64))
    if kind is None:
        raise LocksmithError("This isn't an encrypted Locksmith or age file, so it can't be shared from here.")
    try:
        if kind == 2:
            with age.open_source(Path(path)) as f:   # armor: decoded strictly, whole
                age.read_header(f)
                start = f.tell()
                end = f.seek(0, os.SEEK_END)
            # The payload: a 16-byte nonce, then chunks of CHUNK + TAG bytes; only the last may be shorter,
            # and it holds at least one byte unless it is the only one.
            payload = end - start - 16
            rest = payload % (age.CHUNK + age.TAG)
            if payload < age.TAG or (rest and rest <= age.TAG and payload != age.TAG):
                raise CorruptedError("The age file's length doesn't fit its format.")
            return
        with engine._open_source(Path(path)) as f:   # armor: decoded strictly, whole
            header, _raw, _fmt = engine._read_header(f)
            overhead = engine.FRAME_HDR.size + SUITES[header["suite"]].overhead
            for ct, _last in engine._frames(f, header["chunk"] + overhead):
                if cancel is not None and cancel.is_set():
                    raise CancelledError()
                if len(ct) < overhead:
                    raise CorruptedError("A chunk is malformed.")
    except CorruptedError as e:
        raise LocksmithError(f"This file isn't a complete encrypted file ({e}), so nothing was shared.") from e


def snapshot(path, cancel=None):
    """Return (directory owner, copy): a private copy of ``path``, made and checked before anything is handed
    off. An output with a receipt must match it; any other file must pass ``check_structure``."""
    from . import scratch
    from .osutil import rename_new, temp_path
    from .tools import open_regular
    path = Path(path).absolute()
    with _lock:
        expected = _receipts.get(path)
    if os.name == 'nt':
        from .keys import config_dir
        base = config_dir()  # avoid an inherited shared %TEMP% directory for external handoffs
    else:
        base = None
    folder = tempfile.TemporaryDirectory(prefix='locksmith-share-', dir=base)
    target = Path(folder.name) / path.name
    tmp = temp_path(folder.name)
    try:
        with scratch.tracked(tmp):
            try:
                with open_regular(path) as f, os.fdopen(open_new(tmp), 'wb') as out:
                    if expected is not None and os.fstat(f.fileno()).st_size != expected[0]:
                        raise LocksmithError('Output changed since encryption; nothing was shared.')
                    seen = Receipt() if expected is not None else None
                    while block := f.read(1 << 20):
                        if cancel is not None and cancel.is_set():
                            raise CancelledError()
                        if seen is not None:
                            seen.update(block)
                            if seen.size > expected[0]:
                                break
                        out.write(block)
                    if seen is not None and (seen.size, seen.digest.digest()) != expected:
                        raise LocksmithError('Output changed since encryption; nothing was shared.')
                if expected is None:
                    check_structure(tmp, cancel)   # the copy that is handed off, which can't change
                rename_new(tmp, target)
            finally:
                tmp.unlink(missing_ok=True)
        return folder, target
    except BaseException:
        folder.cleanup()
        raise
