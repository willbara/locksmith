"""Streaming, chunked, authenticated encryption for files, folders and text.

Container layout, version 2 (all integers big-endian; docs/FORMAT.md is the full spec)::

    magic      8 bytes   b"LOCKED\\x00\\x02"
    kc         32 bytes  key commitment, over the DEK and the fixed header
    fixed_len  u32, fixed header (UTF-8 JSON: suite, chunk, nonce prefix, salt, metadata)
    slots_len  u32, key slots (UTF-8 JSON array)
    frames     repeated [u32 ct_len][ct]

Version 1 files (one JSON header holding the commitment and slots) are still read.

A random 256-bit data key (DEK) encrypts the file. It is wrapped once per
"slot": a password slot (KDF + optional keyfile) and/or one slot per
recipient. Recipient slots are classical (X25519) or hybrid post-quantum
(X25519 + ML-KEM-768); a hybrid slot's key needs both shared secrets. Per-layer
keys, the metadata key and the key commitment (which also covers the fixed header)
are derived from the DEK with HKDF-SHA512.

Each frame's plaintext is ``[u8 kind][u32 len][block][zero padding]`` where
kind is 0 = raw, 1 = compressed, 2 = padding only, 3 = part of the signature.
Frame ``i`` uses nonce ``prefix(7) || i(u32) || final(u8)`` and the SHA-256 of
the fixed header as associated data, so frames cannot be reordered, dropped,
truncated or moved between files without detection. The key slots are bound to
nothing but the DEK, so they can change without re-encrypting the frames.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import stat
import struct
import sys
import tarfile
import threading
import time
import unicodedata
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import compress as comp
from . import kdf as kdfmod
from . import metadata, pq, scratch, signing, sshkeys
from .ciphers import NONCE_SIZE, SUITES, SuiteCipher, layer_key_sizes
from .errors import CancelledError, CorruptedError, LocksmithError, WrongKeyError
from .osutil import (
    IS_WINDOWS,
    copy_zone_identifier,
    fsync_dir,
    fsync_tree,
    is_link,
    mark_output,
    mark_untrusted,
    open_new,
    portable_name,
    temp_path,
    windows_unsafe,
)


@dataclass(frozen=True)
class Format:
    """A file format profile: its signature and the labels that domain-separate
    every derived key. A future format version adds a profile here."""
    magic: bytes            # 8 bytes at the start of the file
    version: int            # must match the header's "v"
    label: bytes            # prefix for every HKDF / AEAD label
    hybrid_label: bytes


LOCKED_V1 = Format(b"LOCKED\x00\x01", 1, b"locksmith/v1/", b"locksmith/v1/x25519-mlkem768")
LOCKED_V2 = Format(b"LOCKED\x00\x02", 2, b"locksmith/v2/", b"locksmith/v2/x25519-mlkem768")
FORMATS = {f.magic: f for f in (LOCKED_V1, LOCKED_V2)}
WRITE_FORMAT = LOCKED_V2
MAGIC = WRITE_FORMAT.magic
FIXED_FIELDS = {"v", "suite", "chunk", "np", "salt", "meta"}   # a v2 fixed header has exactly these


def looks_encrypted(head: bytes) -> bool:
    """True if the first bytes are a Locksmith signature."""
    return head[:6] == b"LOCKED"
HYBRID = "x25519-mlkem768"
SSH_RSA = "ssh-rsa"
RECIPIENT_SLOTS = ("x25519", *pq.BY_SLOT, SSH_RSA)
X25519_LEN = pq.X25519_LEN
EXTENSION = ".locked"
ARMOR_BEGIN = "-----BEGIN LOCKSMITH MESSAGE-----"
ARMOR_END = "-----END LOCKSMITH MESSAGE-----"


def is_encrypted_name(name: str) -> bool:
    return name.endswith(EXTENSION) or name.endswith(EXTENSION + ".txt")

MAX_HEADER = 1 << 20
MIN_CHUNK = 1 << 10
MAX_CHUNK = 64 << 20
MAX_SLOTS = 64
MAX_PASSWORD_ATTEMPTS = kdfmod.MAX_PASSWORD_ATTEMPTS
MIN_KEYFILE_ONLY = 32       # bytes a keyfile needs when it is the only secret
MAX_FRAMES = 1 << 32        # the frame counter is 32 bits
# ASCII armor is built and parsed in memory (peak about 4x the size), so it is
# meant for messages and small files only.
MAX_ARMOR_INPUT = 64 << 20        # plaintext size accepted for armored output and in-memory messages
MAX_ARMOR_TEXT = 128 << 20        # armored text accepted when decrypting
NONCE_PREFIX = 7
FRAME_HDR = struct.Struct(">BI")
U32 = struct.Struct(">I")

KIND_RAW, KIND_COMPRESSED, KIND_PAD, KIND_SIG = 0, 1, 2, 3

CHUNK_SIZES = {
    256 << 10: "256 KiB",
    1 << 20: "1 MiB",
    4 << 20: "4 MiB",
    16 << 20: "16 MiB",
}

PADDING = {
    "none": "None",
    "padme": "Padmé (≤12% overhead)",
    "64k": "Round up to 64 KiB",
    "1m": "Round up to 1 MiB",
    "pow2": "Next power of two",
}

Progress = Callable[[float | None, str], None]


# ── options & results ────────────────────────────────────────────────────────

@dataclass
class EncryptOptions:
    suite: str = "aes-256-gcm"
    kdf: str = "argon2id"
    preset: str = "balanced"
    compression: str = comp.DEFAULT_CODEC   # codec id, "none" or "auto"
    level: str = "balanced"
    chunk_size: int = 1 << 20
    padding: str = "none"
    threads: int = 0                        # 0 = automatic
    password: str | None = None
    keyfile: str | None = None
    # Raw keys files are encrypted to: X25519 (32 bytes), X25519 + ML-KEM-768 (1216), or an
    # SSH RSA key blob (sshkeys; any other length, starting with the ssh-rsa type).
    recipients: list[bytes] = field(default_factory=list)
    hide_name: bool = False
    note: str = ""
    armor: bool = False
    strip_metadata: bool = False   # JPEG/PNG/WebP metadata, file times and archive owner names
    hide_recipients: bool = False  # pad recipient slots with dummies so their number is hidden
    signer: bytes | None = None    # raw hybrid private key: sign the file (FORMAT.md §15)
    address_to: bool = False       # list the recipients in the signed metadata ("to", FORMAT.md §7)


@dataclass
class DecryptKeys:
    password: str | None = None
    keyfile: str | None = None
    identities: list[bytes] = field(default_factory=list)  # raw X25519 private
    verifiers: list[bytes] = field(default_factory=list)   # raw locksmith3 keys whose signatures count
    # The encryption keys of all the reader's identities, including locked ones, checked against
    # a signed file's recipient list. The public keys of ``identities`` are always included.
    own_keys: list[bytes] = field(default_factory=list)
    ssh: list[sshkeys.SshIdentity] = field(default_factory=list)   # SSH private keys (Ed25519, RSA)
    # locksmith3 keys the reader trusts (their own, and contacts whose fingerprint they checked). On Windows, a
    # file signed by one of them gets no Mark of the Web it didn't arrive with (osutil.mark_output).
    trusted: list[bytes] = field(default_factory=list)
    approved_kdf: tuple = ()


@dataclass
class FileInfo:
    suite: str
    chunk_size: int
    password_slots: list[dict]
    recipient_slots: int
    needs_keyfile: bool
    header_size: int
    post_quantum_slots: int = 0
    format_version: int = 2

    @property
    def suite_label(self) -> str:
        s = SUITES.get(self.suite)
        return s.label if s else self.suite


@dataclass
class DecryptResult:
    path: Path | None
    meta: dict
    data: bytes | None = None
    skipped: list[str] = field(default_factory=list)  # unsafe archive members left out
    signature: signing.LockedSignature | None = None   # None: the file isn't signed
    # For a validly signed file with a recipient list: "listed" (one of the reader's keys is on
    # it), "not_listed" (opened with a key that isn't) or "password" (opened with a password or
    # keyfile). None: no list, or no signature that vouches for it.
    intent: str | None = None
    # Whether one of the reader's keys (not a password or keyfile) opened it. A validly signed file opened
    # this way without a recipient list could have been addressed but wasn't (audit B7).
    opened_with_key: bool = False


@dataclass
class Extraction:
    skipped: list[str] = field(default_factory=list)  # members left out
    renamed: list[str] = field(default_factory=list)  # members written under another name


# ── small helpers ────────────────────────────────────────────────────────────

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except Exception as e:
        raise CorruptedError("The file header is damaged.") from e


def _hkdf(ikm: bytes, length: int, salt: bytes, info: bytes) -> bytes:
    return HKDF(hashes.SHA512(), length, salt, info).derive(ikm)


def _password_bytes(password: str | None) -> bytes:
    return unicodedata.normalize("NFC", password or "").encode()


def hash_keyfile(path: str) -> bytes:
    from .tools import open_regular

    h = hashlib.sha512()
    with open_regular(Path(path)) as f:
        while block := f.read(1 << 20):
            h.update(block)
    return h.digest()


def auto_threads(threads: int) -> int:
    return threads if threads > 0 else max(1, min(8, os.cpu_count() or 1))


def pad_target(size: int, mode: str) -> int:
    if mode == "padme":
        if size < 2:
            return size
        e = size.bit_length() - 1
        s = e.bit_length()
        mask = (1 << (e - s)) - 1
        return (size + mask) & ~mask
    if mode == "64k":
        return -(-size // (64 << 10)) * (64 << 10)
    if mode == "1m":
        return -(-size // (1 << 20)) * (1 << 20)
    if mode == "pow2":
        return 1 << max(0, (size - 1).bit_length())
    return size


def unique_path(path: Path) -> Path:
    # lexists: a dangling symlink counts as taken, so it is never replaced.
    if not os.path.lexists(path):
        return path
    stem, suffix = path.name, ""
    if path.is_file() or "." in path.name[1:]:
        stem, suffix = path.stem, path.suffix
    n = 1
    while True:
        candidate = path.with_name(f"{stem} ({n}){suffix}")
        if not os.path.lexists(candidate):
            return candidate
        n += 1


def publish_new(src: Path, wanted: Path) -> Path:
    """Same-directory publication, never replacing an intervening file or directory."""
    from .osutil import rename_new
    while True:
        target = unique_path(wanted)
        try:
            rename_new(src, target)
        except FileExistsError:
            continue
        return target


def _read_full(f: BinaryIO, n: int) -> bytes:
    data = f.read(n)
    if len(data) == n or not data:
        return data
    buf = bytearray(data)
    while len(buf) < n:
        part = f.read(n - len(buf))
        if not part:
            break
        buf += part
    return bytes(buf)


def create_private(path: Path) -> BinaryIO:
    """Create a new file readable only by the owner. Never follows or reuses an
    existing path, so a planted symlink cannot redirect the write."""
    return os.fdopen(open_new(path), "wb")


def write_private(path: Path, data: bytes):
    with create_private(path) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def validate_options(opts: EncryptOptions):
    """Reject settings that would produce a file this version cannot read back."""
    if opts.suite not in SUITES:
        raise LocksmithError(f"Unknown cipher suite: {opts.suite}")
    if opts.kdf not in kdfmod.KDFS or opts.preset not in kdfmod.PRESETS:
        raise LocksmithError("Unknown key derivation setting.")
    if opts.compression not in ("auto", "none", *comp.CODECS):
        raise LocksmithError(f"Unknown compression method: {opts.compression}")
    if opts.level not in comp.LEVELS:
        raise LocksmithError(f"Unknown compression level: {opts.level}")
    if not (isinstance(opts.chunk_size, int) and MIN_CHUNK <= opts.chunk_size <= MAX_CHUNK):
        raise LocksmithError("Chunk size is out of range.")
    if opts.padding not in PADDING:
        raise LocksmithError(f"Unknown padding mode: {opts.padding}")
    if not (isinstance(opts.threads, int) and 0 <= opts.threads <= 256):
        raise LocksmithError("Thread count is out of range.")
    if not (opts.password or opts.keyfile or opts.recipients):
        raise LocksmithError("Add a password, a keyfile or at least one recipient.")
    _check_keyfile(opts.password, opts.keyfile)
    _check_recipients(opts.recipients)
    if opts.signer is not None:
        signing.check_signer(opts.signer)
    if opts.address_to:
        if not opts.recipients:
            raise LocksmithError("Only files with public-key recipients can be addressed to specific people: a "
                                 "password or keyfile has no key to list.")
        if opts.signer is None:
            raise LocksmithError("A recipient list only counts in a signed file. Choose who to sign as.")
    # The reader accepts at most MAX_SLOTS slots: never write a file it would refuse.
    opts.recipients = list(dict.fromkeys(opts.recipients))  # a repeated key adds nothing
    slots = len(opts.recipients) + bool(opts.password or opts.keyfile)
    if slots > MAX_SLOTS:
        raise LocksmithError(f"A file can have at most {MAX_SLOTS} ways to open it, counting the password "
                             f"as one. Choose fewer recipients (this needs {slots}).")


def _check_keyfile(password: str | None, keyfile: str | None):
    if keyfile:
        try:
            info = os.stat(keyfile)
        except OSError as e:
            raise LocksmithError(f"Cannot read the keyfile: {e.strerror}") from e
        if not stat.S_ISREG(info.st_mode):
            raise LocksmithError("The keyfile must be a regular file.")
        if info.st_size == 0:
            raise LocksmithError("The keyfile is empty, so it adds no secret.")
        if not password and info.st_size < MIN_KEYFILE_ONLY:
            raise LocksmithError(f"A keyfile used without a password must be at least "
                                 f"{MIN_KEYFILE_ONLY} bytes of random data.")


def _check_recipients(recipients: list[bytes]):
    for rpk in recipients:
        if not isinstance(rpk, bytes):
            raise LocksmithError("A recipient's public key is invalid.")
        if sshkeys.is_rsa_raw(rpk):
            sshkeys.recipient_from_raw(rpk)   # raises unless a usable RSA key
        elif len(rpk) != X25519_LEN and len(rpk) not in pq.BY_RECIPIENT_LEN:
            raise LocksmithError("A recipient's public key is invalid.")


RECIPIENT_LABEL = b"locksmith/v2/recipient\x00"


def recipient_tag(key: bytes) -> bytes:
    """A recipient list entry (FORMAT.md §7): the hash of an encryption key as slots use it."""
    return hashlib.sha256(RECIPIENT_LABEL + key).digest()


def _created(opts: EncryptOptions, now: int) -> dict:
    """The "created" field: when the file was encrypted, left out when metadata is stripped. Readers never
    rely on it, and it would tell recipients when the file was made."""
    return {} if opts.strip_metadata else {"created": now}


def _option_meta(opts: EncryptOptions) -> dict:
    """Metadata that comes from the options: the note and the recipient list."""
    meta = {"signed": opts.signer is not None}
    if opts.note:
        meta["note"] = opts.note
    if opts.address_to:
        meta["to"] = [_b64(recipient_tag(r)) for r in dict.fromkeys(opts.recipients)]
    return meta


def _recipient_list(meta: dict) -> set[bytes] | None:
    """A metadata recipient list, or None when there is none or it isn't well formed."""
    to = meta.get("to")
    if not isinstance(to, list) or not 1 <= len(to) <= MAX_SLOTS:
        return None
    try:
        return {_b64len(entry, 32) for entry in to}
    except (ValueError, TypeError):
        return None


def _intent(meta: dict, signature: signing.LockedSignature | None, k: _Keys, keys: DecryptKeys) -> str | None:
    """What a validly signed file's recipient list says about this reader (FORMAT.md §7). Only a
    verified signature vouches for the list: anyone who can open a file can rewrite its metadata."""
    listed = _recipient_list(meta)
    if listed is None or signature is None or not signature.verified:
        return None
    mine = {*keys.own_keys, *(_Identity(raw).public for raw in keys.identities), *(s.public_raw for s in keys.ssh)}
    if any(recipient_tag(key) in listed for key in mine):
        return "listed"
    return "password" if k.opened_by is None else "not_listed"


class _Checker:
    def __init__(self, cancel: threading.Event | None, progress: Progress | None):
        self.cancel = cancel
        self.progress = progress

    def check(self):
        if self.cancel is not None and self.cancel.is_set():
            raise CancelledError()

    def report(self, fraction: float | None, stage: str):
        if self.progress:
            self.progress(fraction, stage)


# ── key schedule ─────────────────────────────────────────────────────────────

class _Keys:
    def __init__(self, dek: bytes, salt: bytes, suite_id: str, fmt: Format):
        self.fmt = fmt
        self.dek = dek                       # kept for rewriting the key slots
        self.opened_by: bytes | None = None  # the identity's public key whose slot opened the file; None: password
        suite = SUITES.get(suite_id)
        if suite is None:
            raise CorruptedError(f"Unsupported cipher suite: {suite_id}")
        layer_keys = [
            _hkdf(dek, size, salt, fmt.label + f"layer/{i}/{name}".encode())
            for i, (name, size) in enumerate(zip(suite.layers, layer_key_sizes(suite), strict=True))
        ]
        self.cipher = SuiteCipher(suite, layer_keys)
        self.meta_key = _hkdf(dek, 32, salt, fmt.label + b"meta")


def _commitment(dek: bytes, salt: bytes, fmt: Format, fixed: bytes) -> bytes:
    """Version 2 commits to the DEK and the fixed header, so any change to it reads as a
    wrong key; version 1 committed to the DEK alone."""
    extra = hashlib.sha256(fixed).digest() if fmt.version >= 2 else b""
    return _hkdf(dek, 32, salt, fmt.label + b"commit" + extra)


def _password_kek(password: str | None, keyfile_hash: bytes | None, salt: bytes,
                  kdf: str, params: dict, fmt: Format) -> bytes:
    base = kdfmod.derive(_password_bytes(password), salt, kdf, params)
    info = fmt.label + b"pw" + (b"+keyfile" if keyfile_hash else b"")
    return _hkdf(base + (keyfile_hash or b""), 32, salt, info)


def _recipient_kek(shared: bytes, epk: bytes, rpk: bytes, fmt: Format) -> bytes:
    return _hkdf(shared, 32, epk + rpk, fmt.label + b"x25519")


def _hybrid_kek(ss_x: bytes, ss_m: bytes, epk: bytes, kem_ct: bytes, rpk: bytes,
                fmt: Format, kind: str) -> bytes:
    """Combine both shared secrets: the result stays secret unless X25519 *and*
    ML-KEM are broken. The transcript (ephemeral key, KEM ciphertext, recipient's
    full public key) is bound in as well."""
    transcript = hashlib.sha256(epk + kem_ct + rpk).digest()
    label = fmt.hybrid_label if kind == HYBRID else fmt.label + kind.encode()
    return _hkdf(ss_m + ss_x, 32, transcript, label)


def _x25519_exchange(sk: X25519PrivateKey, pk_raw: bytes) -> bytes:
    try:
        return sk.exchange(X25519PublicKey.from_public_bytes(pk_raw))
    except ValueError:
        raise LocksmithError("A recipient's public key is invalid (low-order point).") from None


def _wrap(kek: bytes, dek: bytes, kind: bytes, fmt: Format) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_SIZE)
    return nonce, AESGCM(kek).encrypt(nonce, dek, fmt.label + b"slot/" + kind)


def _unwrap(kek: bytes, nonce: bytes, wrapped: bytes, kind: bytes, fmt: Format) -> bytes | None:
    try:
        return AESGCM(kek).decrypt(nonce, wrapped, fmt.label + b"slot/" + kind)
    except InvalidTag:
        return None


# ── header ───────────────────────────────────────────────────────────────────

@dataclass
class _Written:
    """A new file's header: what goes before the frames, and what the frames authenticate."""
    preamble: bytes
    fixed: bytes        # version 2: the fixed header; version 1: the whole header
    keys: _Keys
    dek: bytes          # kept with the keys derived from it, for rewriting the commitment


META_PAD_STEP = 64 << 10


def _padded_meta(meta: dict) -> bytes:
    """The metadata JSON with a "pad" field of spaces (FORMAT.md §7), so its length shows little about
    the name, note or recipient list: a power of two from 1 KiB up to 64 KiB, then a multiple of 64 KiB."""
    n = len(json.dumps({**meta, "pad": ""}, separators=(",", ":")).encode())   # ASCII: json escapes the rest
    target = max(1024, 1 << (n - 1).bit_length()) if n <= META_PAD_STEP else -(-n // META_PAD_STEP) * META_PAD_STEP
    # Never pad past what the 1 MiB header holds as base64, so a note that fits unpadded still fits.
    target = min(target, max(n, (MAX_HEADER - 512) * 3 // 4 - 16))
    return json.dumps({**meta, "pad": " " * (target - n)}, separators=(",", ":")).encode()


def _build_header(opts: EncryptOptions, meta: dict, chk: _Checker,
                  fmt: Format = WRITE_FORMAT) -> _Written:
    validate_options(opts)
    if opts.signer is not None and fmt.version < 2:
        raise LocksmithError("Only version 2 files can be signed.")
    dek = secrets.token_bytes(32)
    salt = os.urandom(32)
    keys = _Keys(dek, salt, opts.suite, fmt)
    slots = []

    if opts.password or opts.keyfile:
        chk.report(None, "Deriving key")
        slots.append(_password_slot(opts.password, opts.keyfile, opts.kdf, opts.preset, dek, fmt))

    for rpk in opts.recipients:
        slots.append(_recipient_slot(rpk, dek, fmt))
    if opts.hide_recipients and opts.recipients:
        slots += _decoy_slots([s for s in slots if s["t"] != "pw"], bool(opts.password or opts.keyfile),
                              opts.recipients, fmt)

    # Shuffle so slot order leaks nothing about who was added first.
    secrets.SystemRandom().shuffle(slots)

    mnonce = os.urandom(NONCE_SIZE)
    mct = AESGCM(keys.meta_key).encrypt(mnonce, _padded_meta(meta), fmt.label + b"meta")

    header = {
        "v": fmt.version,
        "suite": opts.suite,
        "chunk": opts.chunk_size,
        "np": _b64(os.urandom(NONCE_PREFIX)),
        "salt": _b64(salt),
        "meta": {"n": _b64(mnonce), "c": _b64(mct)},
    }
    too_long = LocksmithError("The note is too long to store in the file. Shorten it and try again.")
    if fmt.version >= 2:
        fixed = json.dumps(header, separators=(",", ":")).encode()
        slots_raw = json.dumps(slots, separators=(",", ":")).encode()
        if len(fixed) > MAX_HEADER or len(slots_raw) > MAX_HEADER:
            raise too_long
        kc = _commitment(dek, salt, fmt, fixed)
        preamble = fmt.magic + kc + U32.pack(len(fixed)) + fixed + U32.pack(len(slots_raw)) + slots_raw
    else:
        header.update(kc=_b64(_commitment(dek, salt, fmt, b"")), slots=slots)
        fixed = json.dumps(header, separators=(",", ":")).encode()
        if len(fixed) > MAX_HEADER:
            raise too_long
        preamble = fmt.magic + U32.pack(len(fixed)) + fixed
    # Hold the new header to the reader's rules, so a mismatch between writer and
    # reader fails here, before anything is written, not when the file is opened.
    try:
        _read_header(io.BytesIO(preamble))
    except CorruptedError as e:
        raise LocksmithError("These settings would make a file that can't be opened. "
                             "Nothing was written.") from e
    return _Written(preamble, fixed, keys, dek)


def _password_slot(password: str | None, keyfile: str | None, kdf: str, preset: str, dek: bytes,
                   fmt: Format) -> dict:
    kf_hash = hash_keyfile(keyfile) if keyfile else None
    psalt = kdfmod.new_salt()
    # The empty password is public. A keyfile guess costs the same once an attacker
    # computes that fixed KDF result, so stretching a known input only costs the reader.
    if keyfile and not password and fmt.version >= 2:
        kdf, params = "pbkdf2-sha512", {"i": 1}
    else:
        params = kdfmod.params_for(kdf, preset)
    kek = _password_kek(password, kf_hash, psalt, kdf, params, fmt)
    nonce, wrapped = _wrap(kek, dek, b"pw", fmt)
    return {"t": "pw", "kdf": kdf, "p": params, "salt": _b64(psalt), "kf": bool(kf_hash),
            "n": _b64(nonce), "w": _b64(wrapped)}


def _rsa_kek(secret: bytes, ciphertext: bytes, rpk: bytes, fmt: Format) -> bytes:
    return _hkdf(secret, 32, hashlib.sha256(ciphertext + rpk).digest(), fmt.label + SSH_RSA.encode())


def _recipient_slot(rpk: bytes, dek: bytes, fmt: Format) -> dict:
    if sshkeys.is_rsa_raw(rpk):
        # RSA can't take part in a key exchange: a random secret is sent under RSA-OAEP, and the
        # slot's key is derived from it, the ciphertext and the recipient's key (FORMAT.md §3).
        if fmt.version < 2:
            raise LocksmithError("Only version 2 files can have SSH RSA recipients.")
        secret = secrets.token_bytes(32)
        ct = sshkeys.rsa_encrypt(rpk, secret, fmt.label + SSH_RSA.encode())
        nonce, wrapped = _wrap(_rsa_kek(secret, ct, rpk, fmt), dek, SSH_RSA.encode(), fmt)
        return {"t": SSH_RSA, "c": _b64(ct), "n": _b64(nonce), "w": _b64(wrapped)}
    eph = X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes_raw()
    ss_x = _x25519_exchange(eph, rpk[:X25519_LEN])
    if len(rpk) == X25519_LEN:
        nonce, wrapped = _wrap(_recipient_kek(ss_x, epk, rpk, fmt), dek, b"x25519", fmt)
        return {"t": "x25519", "epk": _b64(epk), "n": _b64(nonce), "w": _b64(wrapped)}
    profile = pq.BY_RECIPIENT_LEN[len(rpk)]
    kind = profile.slot
    if fmt.version < 2 and kind != HYBRID:
        raise LocksmithError("This recipient requires version 2 of the Locksmith format.")
    try:
        ss_m, kem_ct = profile.public_key.from_public_bytes(rpk[X25519_LEN:]).encapsulate()
    except ValueError:
        raise LocksmithError("A recipient's post-quantum key is invalid.") from None
    kek = _hybrid_kek(ss_x, ss_m, epk, kem_ct, rpk, fmt, kind)
    nonce, wrapped = _wrap(kek, dek, kind.encode(), fmt)
    return {"t": kind, "epk": _b64(epk), "kct": _b64(kem_ct), "n": _b64(nonce), "w": _b64(wrapped)}


def recipient_slot_target(real: int, password: bool) -> int:
    """How many recipient slots a file with ``real`` recipients gets when their number is
    hidden: the next of 8, 16, 32 or 64, keeping the whole file within MAX_SLOTS."""
    target = 8
    while target < real:
        target *= 2
    return max(real, min(target, MAX_SLOTS - password))


MAX_THROWAWAY_RSA_BITS = 4096   # larger RSA keys take too long to generate just for decoys


def _slot_shape(slot: dict) -> tuple[str, int]:
    """What an observer sees of a recipient slot: its type, and for RSA its ciphertext length."""
    return slot["t"], len(_unb64(slot["c"])) if slot["t"] == SSH_RSA else 0


def _decoy_slots(recipient_slots: list[dict], password: bool, known: list[bytes], fmt: Format) -> list[dict]:
    """Decoy slots that hide how many recipients a file has (FORMAT.md §3, "Decoy slots"). Each kind
    of slot present (X25519, hybrid, or RSA with one ciphertext size) is rounded up on its own to 8,
    16, 32 or 64, so the file shows which kinds it has and only a range (1-8, 9-16, ...) for each,
    except that a kind the slot limit leaves short shows a narrower range, or its exact count when
    no room is left; one shared total
    would show exactly how many of the rarer kinds there are (audit A9). Within MAX_SLOTS the largest
    kinds are rounded first; one that no longer fits gets as many decoys as there is room for. Every decoy is a genuine slot wrapping a random
    value: X25519 and hybrid ones for keys thrown away at once; RSA ones for a recipient key of the
    same size (``known`` raw keys), or a throwaway key of that size up to 4096 bits, so their
    ciphertexts look like real ones even to someone who knows the recipients' keys."""
    counts: dict[tuple[str, int], int] = {}
    for slot in recipient_slots:
        counts[_slot_shape(slot)] = counts.get(_slot_shape(slot), 0) + 1
    room = MAX_SLOTS - password - len(recipient_slots)
    rsa_keys = {}
    for raw in known:
        if sshkeys.is_rsa_raw(raw):
            rsa_keys.setdefault((sshkeys.rsa_public(raw).key_size + 7) // 8, []).append(raw)
    decoys = []
    for (kind, size), count in sorted(counts.items(), key=lambda kv: -kv[1]):
        extra = min(recipient_slot_target(count, False) - count, room)
        if extra <= 0:
            continue
        if kind == SSH_RSA:
            targets = rsa_keys.get(size) or _throwaway_rsa(size)
            if not targets:
                continue
            decoys += [_recipient_slot(secrets.choice(targets), secrets.token_bytes(32), fmt) for _ in range(extra)]
        else:
            decoys += [_recipient_slot(raw, secrets.token_bytes(32), fmt)
                       for raw in _decoy_keys(extra, pq.BY_SLOT.get(kind))]
        room -= extra
    return decoys


def _throwaway_rsa(size: int) -> list[bytes]:
    """An RSA key blob with ``size``-byte ciphertexts, made for decoys and then forgotten."""
    if size * 8 > MAX_THROWAWAY_RSA_BITS:
        return []
    from cryptography.hazmat.primitives.asymmetric import rsa
    return [sshkeys.public_blob(rsa.generate_private_key(public_exponent=65537, key_size=size * 8).public_key())]


def _decoy_keys(n: int, profile: pq.Kem | None) -> list[bytes]:
    keys = []
    for _ in range(n):
        raw = X25519PrivateKey.generate().public_key().public_bytes_raw()
        if profile is not None:
            raw += profile.private_key.generate().public_key().public_bytes_raw()
        keys.append(raw)
    return keys


def _read_sized(f: BinaryIO) -> bytes:
    raw_len = f.read(4)
    if len(raw_len) != 4:
        raise CorruptedError("The file is truncated.")
    (n,) = U32.unpack(raw_len)
    if n > MAX_HEADER:
        raise CorruptedError("The file header is damaged.")
    raw = f.read(n)
    if len(raw) != n:
        raise CorruptedError("The file is truncated.")
    return raw


def _read_header(f: BinaryIO) -> tuple[dict, bytes, Format]:
    """Parse the header. Returns its fields (for version 2, the fixed header plus "kc" and
    "slots", so both versions look alike), the bytes the frames authenticate, and the format."""
    magic = f.read(8)
    fmt = FORMATS.get(magic)
    if fmt is None:
        if magic[:6] == b"LOCKED":
            raise CorruptedError("This file was made by a newer version of Locksmith.")
        raise CorruptedError("This is not a Locksmith file.")
    if fmt.version >= 2:
        kc = f.read(32)
        if len(kc) != 32:
            raise CorruptedError("The file is truncated.")
    raw = _read_sized(f)
    slots_raw = _read_sized(f) if fmt.version >= 2 else None
    try:
        header = json.loads(raw)
        if fmt.version >= 2:
            if not isinstance(header, dict) or set(header) != FIXED_FIELDS:
                raise ValueError
            header = {**header, "kc": _b64(kc), "slots": json.loads(slots_raw)}
        _check_header(header, fmt)
    except CorruptedError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
        # RecursionError: deeply nested JSON, such as a header of 200,000 "[".
        raise CorruptedError("The file header is damaged.") from e
    return header, raw, fmt


def _b64len(value, n: int | None = None, max_len: int = 1 << 16) -> bytes:
    if not isinstance(value, str):
        raise ValueError
    raw = base64.b64decode(value, validate=True)
    if (n is not None and len(raw) != n) or len(raw) > max_len:
        raise ValueError
    return raw


def _check_header(h: dict, fmt: Format):
    """Validate every field's type and size up front, so later code never hits
    a malformed value from a crafted file."""
    if not isinstance(h, dict) or h.get("v") != fmt.version:
        raise ValueError
    chunk = h["chunk"]
    if isinstance(chunk, bool) or not (isinstance(chunk, int) and MIN_CHUNK <= chunk <= MAX_CHUNK):
        raise ValueError
    if h["suite"] not in SUITES:
        raise ValueError
    _b64len(h["np"], NONCE_PREFIX)
    _b64len(h["salt"], 32)
    _b64len(h["kc"], 32)
    _b64len(h["meta"]["n"], NONCE_SIZE)
    _b64len(h["meta"]["c"], max_len=MAX_HEADER)
    slots = h["slots"]
    if not isinstance(slots, list) or not 1 <= len(slots) <= MAX_SLOTS:
        raise ValueError
    for slot in slots:
        kind = slot["t"]
        _b64len(slot["n"], NONCE_SIZE)
        _b64len(slot["w"], 32 + 16)
        if kind == "pw":
            if not isinstance(slot["p"], dict) or not isinstance(slot.get("kf", False), bool):
                raise ValueError
            _b64len(slot["salt"], kdfmod.SALT_LEN)
            kdfmod.validate(slot["kdf"], slot["p"])
        elif kind == "x25519":
            _b64len(slot["epk"], X25519_LEN)
        elif kind in pq.BY_SLOT and (fmt.version >= 2 or kind == HYBRID):
            _b64len(slot["epk"], X25519_LEN)
            _b64len(slot["kct"], pq.BY_SLOT[kind].ciphertext_len)
        elif kind == SSH_RSA and fmt.version >= 2:
            # RSA-OAEP ciphertext: as long as the key's modulus, 2048 to 16384 bits.
            if len(_b64len(slot["c"], max_len=sshkeys.MAX_RSA_BITS // 8)) < sshkeys.MIN_RSA_BITS // 8:
                raise ValueError
        else:
            raise ValueError


def _info_from_header(header: dict, raw: bytes, fmt: Format) -> FileInfo:
    pw = [s for s in header["slots"] if s.get("t") == "pw"]
    return FileInfo(
        suite=header["suite"],
        chunk_size=header["chunk"],
        password_slots=[{"kdf": s["kdf"], "params": s["p"], "keyfile": s.get("kf", False)}
                        for s in pw],
        recipient_slots=sum(1 for s in header["slots"] if s.get("t") in RECIPIENT_SLOTS),
        post_quantum_slots=sum(1 for s in header["slots"] if s.get("t") in pq.BY_SLOT),
        needs_keyfile=any(s.get("kf") for s in pw),
        header_size=len(raw),
        format_version=fmt.version,
    )


def inspect(path: str | Path) -> FileInfo:
    with _open_source(Path(path)) as f:
        header, raw, fmt = _read_header(f)
    return _info_from_header(header, raw, fmt)


def inspect_bytes(blob: bytes) -> FileInfo:
    header, raw, fmt = _read_header(io.BytesIO(blob))
    return _info_from_header(header, raw, fmt)


class _Identity:
    """A raw private key (classical or hybrid) prepared for unwrapping slots."""

    def __init__(self, raw: bytes):
        try:
            self.profile = pq.private_profile(raw)
        except ValueError:
            raise LocksmithError("An identity's private key is damaged.") from None
        self.x25519 = X25519PrivateKey.from_private_bytes(raw[:X25519_LEN])
        self.x25519_public = self.x25519.public_key().public_bytes_raw()
        self.mlkem = pq.private_key(raw, self.profile) if self.profile is not None else None
        self.public = self.x25519_public + (self.mlkem.public_key().public_bytes_raw() if self.mlkem else b"")


def _unlock(header: dict, raw: bytes, keys: DecryptKeys, chk: _Checker, fmt: Format) -> _Keys:
    salt = _unb64(header["salt"])
    commitment = _unb64(header["kc"])
    dek = None

    def committed(candidate: bytes | None) -> bytes | None:
        # A slot whose key fails the commitment is treated like a slot that didn't open:
        # the search goes on, and a tampered header reads as a wrong key, not a separate
        # error that tells a prober their slot unwrapped.
        if candidate is None:
            return None
        ok = hmac.compare_digest(_commitment(candidate, salt, fmt, raw), commitment)
        return candidate if ok else None

    idents = [_Identity(raw) for raw in keys.identities] + \
        [_Identity(s.x25519) for s in keys.ssh if s.x25519 is not None]
    rsa_keys = [s for s in keys.ssh if s.rsa_key is not None]
    opened_by = None
    for slot in header["slots"]:
        chk.check()
        slot_kind = slot["t"]
        if slot_kind == SSH_RSA:
            for ident in rsa_keys:
                ct = _unb64(slot["c"])
                secret = sshkeys.rsa_decrypt(ident.rsa_key, ct, fmt.label + SSH_RSA.encode())
                if secret is None:
                    continue
                kek = _rsa_kek(secret, ct, ident.public_raw, fmt)
                dek = committed(_unwrap(kek, _unb64(slot["n"]), _unb64(slot["w"]), SSH_RSA.encode(), fmt))
                if dek:
                    opened_by = ident.public_raw
                    break
            if dek:
                break
            continue
        if slot_kind not in RECIPIENT_SLOTS or not idents:
            continue
        epk = _unb64(slot["epk"])
        eph = X25519PublicKey.from_public_bytes(epk)
        profile = pq.BY_SLOT.get(slot_kind)
        kem_ct = _unb64(slot["kct"]) if profile is not None else None
        for ident in idents:
            if profile is not None and ident.profile != profile:
                continue
            try:
                ss_x = ident.x25519.exchange(eph)
            except ValueError:
                continue
            if profile is None:
                kek, kind = _recipient_kek(ss_x, epk, ident.x25519_public, fmt), b"x25519"
            else:
                # The KEM uses implicit rejection. The authenticated unwrap detects a wrong key.
                ss_m = ident.mlkem.decapsulate(kem_ct)
                kek = _hybrid_kek(ss_x, ss_m, epk, kem_ct, ident.public, fmt, slot_kind)
                kind = slot_kind.encode()
            dek = committed(_unwrap(kek, _unb64(slot["n"]), _unb64(slot["w"]), kind, fmt))
            if dek:
                opened_by = ident.public
                break
        if dek:
            break

    if dek is None and (keys.password or keys.keyfile):
        kdfmod.check_budget(_info_from_header(header, raw, fmt).password_slots, keys.approved_kdf)
        kf_hash = hash_keyfile(keys.keyfile) if keys.keyfile else None
        candidates = [s for s in header["slots"]
                      if s["t"] == "pw" and bool(s.get("kf")) == bool(kf_hash)]
        for slot in candidates[:MAX_PASSWORD_ATTEMPTS]:
            chk.check()
            chk.report(None, "Deriving key")
            kek = _password_kek(keys.password, kf_hash, _unb64(slot["salt"]),
                                slot["kdf"], slot["p"], fmt)
            dek = committed(_unwrap(kek, _unb64(slot["n"]), _unb64(slot["w"]), b"pw", fmt))
            if dek:
                break

    if dek is None:
        needs_kf = any(s.get("t") == "pw" and s.get("kf") for s in header["slots"])
        has_pw = any(s.get("t") == "pw" for s in header["slots"])
        if needs_kf and not keys.keyfile:
            raise WrongKeyError("This file also needs its keyfile.")
        if not has_pw:
            raise WrongKeyError("None of your identities can open this file.")
        raise WrongKeyError("Wrong password, keyfile or identity.")

    k = _Keys(dek, salt, header["suite"], fmt)
    k.opened_by = opened_by
    return k


# Expected type of each metadata field. The sender chooses the metadata, so a
# field of the wrong type (e.g. a list as "comp") is dropped rather than trusted.
_META_TYPES = {"name": str, "kind": str, "comp": str, "note": str, "size": int, "mtime": int,
               "created": int, "items": int, "to": list}


def _read_meta(header: dict, keys: _Keys) -> dict:
    try:
        m = header["meta"]
        plain = AESGCM(keys.meta_key).decrypt(_unb64(m["n"]), _unb64(m["c"]),
                                              keys.fmt.label + b"meta")
        meta = json.loads(plain)
        if not isinstance(meta, dict):
            raise ValueError
    except (InvalidTag, KeyError, ValueError, RecursionError) as e:
        raise CorruptedError("The encrypted metadata is damaged.") from e
    return {k: v for k, v in meta.items() if k != "pad" and
            (k not in _META_TYPES or (isinstance(v, _META_TYPES[k]) and not isinstance(v, bool)))}


# ── free disk space ──────────────────────────────────────────────────────────

DISK_RESERVE = 1 << 30   # free space a decryption never goes below (or 2% of the disk, if larger)


def _size_text(n: int) -> str:
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


class _DiskGuard:
    """Stops decryption before it fills the disk. A small crafted file can expand into
    tens of GiB, and a full disk makes other programs' writes fail, which can damage their
    data. Writing stops while the larger of 1 GiB and 2% of the disk is still free, or half
    the space that was free at the start when that is less, so even a nearly full disk
    never fills up. A real file that doesn't fit stops the same way, only earlier."""

    def __init__(self, folder: Path):
        self.folder = folder
        try:
            usage = shutil.disk_usage(folder)
        except OSError:
            self.reserve = None   # a file system that can't say (some network or FUSE mounts): no guard
            return
        self.reserve = min(max(DISK_RESERVE, usage.total // 50), usage.free // 2)

    def need(self, n: int):
        """Raise unless ``n`` more bytes can be written without going below the reserve."""
        if n <= 0 or self.reserve is None:
            return
        try:
            free = shutil.disk_usage(self.folder).free
        except OSError:
            return   # the folder is being removed, or the drive went away: the write itself will say
        if free - n < self.reserve:
            raise LocksmithError(f"Stopped before the disk filled up: decrypting this needs more space than "
                                 f"{self.folder} has free (Locksmith always leaves {_size_text(self.reserve)}). "
                                 "Free up space or choose another output folder. Nothing was kept.")


# ── frame streams ────────────────────────────────────────────────────────────

def _nonce(prefix: bytes, index: int, final: bool) -> bytes:
    return prefix + U32.pack(index) + (b"\x01" if final else b"\x00")


FRAME_BATCH_BYTES = 32 << 20


def _encrypt_stream(src: BinaryIO, total: int, out: BinaryIO, head: _Written,
                    opts: EncryptOptions, codec_id: str, chk: _Checker,
                    max_input: int | None = None):
    keys = head.keys
    prefix = _unb64(json.loads(head.fixed)["np"])
    aad = hashlib.sha256(head.fixed).digest()
    content_hash = hashlib.sha512() if opts.signer is not None else None   # what a signature covers
    chunk = opts.chunk_size
    codec = comp.CODECS.get(codec_id)
    level = codec.levels[opts.level] if codec else 0
    threads = auto_threads(opts.threads)
    batch = max(1, min(threads * 2, FRAME_BATCH_BYTES // chunk))
    compressing = codec is not None

    def make_frame(block: bytes) -> bytes:
        if compressing and block:
            packed = codec.compress(block, level)
            if len(packed) < len(block):
                return FRAME_HDR.pack(KIND_COMPRESSED, len(packed)) + packed
        return FRAME_HDR.pack(KIND_RAW, len(block)) + block

    def seal(item: tuple[int, bytes, bool]) -> bytes:
        idx, frame, final = item
        if idx >= MAX_FRAMES:
            raise LocksmithError("File too large for this chunk size. Choose a larger chunk size.")
        return keys.cipher.seal(_nonce(prefix, idx, final), frame, aad)

    def write(ct: bytes):
        out.write(U32.pack(len(ct)))
        out.write(ct)

    out.write(head.preamble)

    index = 0
    payload = 0
    done = 0
    pending: bytes | None = None
    started = time.monotonic()

    with (ThreadPoolExecutor(min(threads, batch)) if threads > 1 and total > chunk else nullcontext()) as pool:
        process = pool.map if pool else map
        while True:
            chk.check()
            blocks = []
            for _ in range(batch):
                b = _read_full(src, chunk)
                if not b:
                    break
                blocks.append(b)
            if not blocks:
                break
            done += sum(map(len, blocks))
            if content_hash is not None:
                for b in blocks:
                    content_hash.update(b)
            # Checked on what is actually read: a folder's archive is larger than its
            # files, and a file can grow while it is read.
            if max_input is not None and done > max_input:
                raise armor_too_large()

            frames = list(process(make_frame, blocks) if compressing else map(make_frame, blocks))
            # Adaptive compression: give up early on incompressible data.
            if compressing and index == 0 and pending is None:
                raw = sum(map(len, blocks))
                packed = sum(len(fr) - FRAME_HDR.size for fr in frames)
                if packed > raw * 0.97:
                    compressing = False

            if pending is not None:
                frames.insert(0, pending)
            pending = frames.pop()
            if frames:
                items = [(index + i, fr, False) for i, fr in enumerate(frames)]
                for ct in process(seal, items):
                    write(ct)
                index += len(frames)
                payload += sum(map(len, frames))

            rate = done / max(time.monotonic() - started, 1e-6)
            chk.report(min(done / total, 1.0) if total else None,
                       f"Encrypting · {_rate(rate)}")

    # Final frames: the last data frame plus any size-hiding padding.
    if pending is None:
        pending = make_frame(b"")
    total_len = payload + len(pending)
    pad = pad_target(total_len, opts.padding) - total_len
    frame_cap = chunk + FRAME_HDR.size
    added = min(pad, max(0, frame_cap - len(pending)))
    tail = [pending + bytes(added)]
    pad -= added
    while pad > 0:
        chk.check()
        write(seal((index, tail.pop(), False)))
        index += 1
        take = min(pad, frame_cap - FRAME_HDR.size)
        tail.append(FRAME_HDR.pack(KIND_PAD, 0) + bytes(take))
        pad -= take
    if opts.signer is not None:
        # Last of all, the signature, split into chunk-sized blocks (FORMAT.md §15).
        chk.report(None, "Signing")
        # Stripping metadata leaves out when the file was made: the signature's time is 0 ("not said").
        sig = signing.sign_locked(opts.signer, head.fixed, content_hash.digest(),
                                  created=0 if opts.strip_metadata else None)
        tail += [FRAME_HDR.pack(KIND_SIG, len(part)) + part
                 for part in (sig[i:i + chunk] for i in range(0, len(sig), chunk))]
    for i, fr in enumerate(tail):
        chk.check()
        write(seal((index + i, fr, i == len(tail) - 1)))


def _frames(f: BinaryIO, limit: int):
    """Yield (ciphertext, is_last) pairs, looking one frame ahead for EOF."""
    def read_one():
        raw = f.read(4)
        if not raw:
            return None
        if len(raw) != 4:
            raise CorruptedError("The file is truncated.")
        (n,) = U32.unpack(raw)
        if n > limit:
            raise CorruptedError("The file is damaged (frame too large).")
        ct = _read_full(f, n)
        if len(ct) != n:
            raise CorruptedError("The file is truncated.")
        return ct

    cur = read_one()
    if cur is None:
        raise CorruptedError("The file is truncated (no data).")
    while cur is not None:
        nxt = read_one()
        yield cur, nxt is None
        cur = nxt


def _decrypt_stream(f: BinaryIO, total: int, header: dict, raw_header: bytes,
                    keys: _Keys, meta: dict, out: BinaryIO, threads: int, chk: _Checker,
                    max_output: int | None = None, space: _DiskGuard | None = None) -> tuple[bytes, bytes]:
    """Decrypt the frames after the header into ``out``. ``max_output`` caps the total
    plaintext: chunks are capped one by one, but many small chunks can still expand
    without limit, which matters when ``out`` is in memory. ``space`` stops the writing
    before it would fill the disk ``out`` is on. Returns the SHA-512 of the content and
    the signature frames' bytes (empty when the file isn't signed), which the caller
    checks before anything is shown or moved into place."""
    prefix = _unb64(header["np"])
    aad = hashlib.sha256(raw_header).digest()
    chunk = header["chunk"]
    codec = comp.CODECS.get(meta.get("comp", "none"))
    limit = chunk + FRAME_HDR.size + keys.cipher.suite.overhead
    threads = auto_threads(threads)
    batch = max(1, min(threads * 2, FRAME_BATCH_BYTES // chunk))

    def open_frame(item) -> tuple[int, bytes | memoryview]:
        idx, ct, final = item
        if idx >= MAX_FRAMES:
            raise CorruptedError("The file has too many chunks.")
        try:
            frame = keys.cipher.open(_nonce(prefix, idx, final), ct, aad)
        except InvalidTag:
            raise CorruptedError(
                f"Authentication failed at chunk {idx + 1}: "
                "the file was modified, reordered or truncated.") from None
        if len(frame) < FRAME_HDR.size:
            raise CorruptedError("A chunk is malformed.")
        kind, n = FRAME_HDR.unpack_from(frame)
        end = FRAME_HDR.size + n
        # Everything after the block is padding and must be zero; a padding frame
        # carries no block. The writer never does otherwise, so reject any other layout.
        if end > len(frame) or frame.count(0, end) != len(frame) - end or (kind == KIND_PAD and n):
            raise CorruptedError("A chunk is malformed.")
        block = memoryview(frame)[FRAME_HDR.size:end]
        if kind == KIND_COMPRESSED:
            if codec is None:
                raise CorruptedError("Unknown compression method.")
            return kind, codec.decompress(block, chunk)
        if kind in (KIND_RAW, KIND_PAD) or (kind == KIND_SIG and keys.fmt.version >= 2):
            return kind, block
        raise CorruptedError("A chunk is malformed.")

    index = 0
    written = 0
    stage = 0           # frames come in order: content (0), padding (1), signature (2)
    seen = 0
    signed = meta.get("signed") if keys.fmt.version >= 2 else False
    content_hash = hashlib.sha512() if signed is not False else None
    signature = bytearray()
    started = time.monotonic()
    it = _frames(f, limit)
    with (ThreadPoolExecutor(min(threads, batch)) if threads > 1 and total > chunk else nullcontext()) as pool:
        process = pool.map if pool else map
        while True:
            chk.check()
            items = []
            for ct, last in it:
                items.append((index + len(items), ct, last))
                if len(items) >= batch:
                    break
            if not items:
                break
            opened = list(process(open_frame, items))
            if space is not None:
                space.need(sum(len(plain) for kind, plain in opened if kind in (KIND_RAW, KIND_COMPRESSED)))
            for kind, plain in opened:
                frame_stage = 2 if kind == KIND_SIG else 1 if kind == KIND_PAD else 0
                if frame_stage < stage or (frame_stage and not seen):   # content always comes first
                    raise CorruptedError("A chunk is malformed.")
                seen += 1
                stage = frame_stage
                if kind == KIND_SIG:
                    if signed is False:
                        raise CorruptedError("Unexpected signature in an unsigned file.")
                    signature += plain
                    if len(signature) > signing.MAX_LOCKED_LEN:
                        raise CorruptedError("The file's signature is damaged.")
                elif kind != KIND_PAD:
                    written += len(plain)
                    if max_output is not None and written > max_output:
                        raise CorruptedError(f"The content is larger than {max_output >> 20} MiB, "
                                             "the limit for messages opened in memory.")
                    if content_hash is not None:
                        content_hash.update(plain)
                    out.write(plain)
            index += len(items)
            pos = f.tell() if f.seekable() else 0
            rate = pos / max(time.monotonic() - started, 1e-6)
            chk.report(min(pos / total, 1.0) if total else None, f"Decrypting · {_rate(rate)}")
    if signed is True and not signature:
        raise CorruptedError("The file's signature is missing.")
    return content_hash.digest() if content_hash is not None else b"", bytes(signature)


def _rate(bps: float) -> str:
    for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
        if bps < 1000:
            return f"{bps:.0f} {unit}"
        bps /= 1000
    return f"{bps:.1f} TB/s"


# ── sources: files, folders, bundles ─────────────────────────────────────────

def _without_owner(info: tarfile.TarInfo) -> tarfile.TarInfo:
    """No user or group names or ids in an archive, even without metadata removal: they only
    tell recipients the sender's login name, and extraction never uses them."""
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


# What one folder archive may hold. Extraction keeps some bookkeeping per member, so a crafted archive is
# refused before it can exhaust memory. The writer counts with the same limits (and a cost that covers the
# PAX records tarfile adds), so every archive Locksmith writes can be read back; they are far beyond any
# real folder, so archives written before they existed open too.
MAX_ARCHIVE_MEMBERS = 1_000_000
MAX_ARCHIVE_DEPTH = 1024
MAX_ARCHIVE_NAMES = 256 << 20   # names, link targets and PAX records of all members together


def _archive_cost(info: tarfile.TarInfo) -> int:
    """At least what extraction charges a member to MAX_ARCHIVE_NAMES: its names and PAX records."""
    size = sum(len(n.encode(errors="surrogateescape")) for n in (info.name, info.linkname))   # names need not be UTF-8
    return 2 * size + 64


class _ArchiveBudget:
    def __init__(self):
        self.members = self.names = 0

    def add(self, info: tarfile.TarInfo) -> tarfile.TarInfo:
        self.members += 1
        self.names += _archive_cost(info)
        if (self.members > MAX_ARCHIVE_MEMBERS or self.names > MAX_ARCHIVE_NAMES
                or info.name.count("/") > MAX_ARCHIVE_DEPTH):
            raise LocksmithError(f"This holds more than {MAX_ARCHIVE_MEMBERS:,} items, or folders nested too "
                                 "deeply, for one encrypted file. Encrypt it in parts.")
        return info


class _TarStream(io.RawIOBase):
    """Streams a tar archive of the given paths without a temp file."""

    def __init__(self, items: list[tuple[Path, str]], strip: bool = False, stats: dict | None = None):
        super().__init__()
        self._strip = strip
        self._stats = stats if stats is not None else {}
        rfd, wfd = os.pipe()
        self._r = os.fdopen(rfd, "rb")
        self._w = os.fdopen(wfd, "wb")
        self._error: BaseException | None = None
        self._budget = _ArchiveBudget()
        self._thread = threading.Thread(target=self._run, args=(items,), daemon=True)
        self._thread.start()

    def _run(self, items):
        try:
            with tarfile.open(fileobj=self._w, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                for path, arcname in items:
                    if self._strip:
                        self._add_stripped(tar, Path(path), arcname)
                    else:
                        tar.add(str(path), arcname=arcname, filter=lambda i: self._budget.add(_without_owner(i)))
        except BrokenPipeError:
            pass
        except BaseException as e:  # surfaced to the reader
            self._error = e
        finally:
            try:
                self._w.close()
            except OSError:
                pass

    def _add_stripped(self, tar: tarfile.TarFile, path: Path, arcname: str):
        """Like tar.add, but strips image metadata and anonymises every entry
        (no user or group names or ids, no original timestamps)."""
        info = tar.gettarinfo(str(path), arcname)
        if info is None:  # sockets and similar cannot be archived
            return
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = int(time.time())
        self._budget.add(info)
        if info.isreg():
            plan = metadata.plan_for(path)
            metadata.tally(self._stats, plan)
            if plan is None:
                with open(path, "rb") as fh:
                    tar.addfile(info, fh)
            else:
                info.size = plan.size
                with metadata.PlanReader(path, plan.plan) as fh:
                    tar.addfile(info, fh)
        elif info.isdir():
            tar.addfile(info)
            for child in sorted(os.listdir(path)):
                self._add_stripped(tar, path / child, f"{arcname}/{child}")
        else:
            tar.addfile(info)

    def readable(self):
        return True

    def read(self, n=-1):
        data = self._r.read(n)
        if not data:
            self._thread.join()
            if self._error:
                raise LocksmithError(f"Could not read folder: {self._error}")
        return data

    def close(self):
        self._r.close()
        self._thread.join(timeout=5)
        super().close()


def _tree_size(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size + 1024
    total = 0
    for root, dirs, files in os.walk(path):
        total += 512 * (len(dirs) + 1)
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name)) + 1024
            except OSError:
                pass
    return total


def _codec_for(opts: EncryptOptions, paths: list[Path]) -> str:
    if opts.compression == "auto":
        if len(paths) == 1 and paths[0].is_file() and \
                paths[0].suffix.lower() in comp.PRECOMPRESSED:
            return "none"
        return comp.DEFAULT_CODEC
    return opts.compression if opts.compression in comp.CODECS else "none"


def _output_name(opts: EncryptOptions, base: str) -> str:
    stem = secrets.token_hex(8) if opts.hide_name else base
    return stem + EXTENSION + (".txt" if opts.armor else "")


def check_sources(paths: list[Path], out_dir: Path | None) -> tuple[list[Path], Path]:
    """The checks every encryption (Locksmith or age) makes before reading anything. Returns the
    paths and the output folder (by default, the first item's folder)."""
    paths = [Path(p) for p in paths]
    if not paths:
        raise LocksmithError("Nothing to encrypt.")
    for p in paths:
        # A link given directly would encrypt (or, for a folder, only store) the link while
        # shredding removed just the link, leaving the real data in plaintext. Links inside
        # a folder are fine: they are stored as links.
        if is_link(p):
            raise LocksmithError(f"{p.name} is a link. Add the file or folder it points to instead.")
        if not p.exists():
            raise LocksmithError(f"{p.name} no longer exists.")
    # Several items go into one archive, each under its own name. Two with the same name (or names that
    # differ only in case, which Windows and some drives don't tell apart) can't both be unpacked: the
    # second would be left out, and it may be the only copy once the originals are shredded.
    names: dict[str, Path] = {}
    for p in paths:
        other = names.setdefault(p.name.casefold(), p)
        if other is not p:
            raise LocksmithError(f"Two of the items have the same name: “{other.name}” in {other.parent} and "
                                 f"“{p.name}” in {p.parent}. One archive can't hold both. Rename one, or "
                                 "encrypt them separately.")
    out_dir = Path(out_dir) if out_dir else paths[0].parent
    resolved_out = out_dir.resolve()
    for p in paths:
        if p.is_dir() and resolved_out.is_relative_to(p.resolve()):
            raise LocksmithError(f"The output folder is inside “{p.name}”, the folder being encrypted. "
                                 "Choose an output folder outside it.")
    return paths, out_dir


def armor_too_large() -> LocksmithError:
    return LocksmithError(f"Text (ASCII armor) output is limited to {MAX_ARMOR_INPUT >> 20} MiB. "
                          "Turn off ASCII armor for larger files.")


def encrypt_paths(paths: list[Path], out_dir: Path | None, opts: EncryptOptions,
                  bundle_name: str | None = None, progress: Progress | None = None,
                  cancel: threading.Event | None = None, verify: bool = False,
                  stats: dict | None = None) -> Path:
    """Encrypt one file, one folder, or several items bundled as one archive.

    With ``verify``, the written file is read back and every chunk is
    authenticated and decoded before it is moved into place.

    With ``opts.strip_metadata``, ``stats`` (if given) receives counts of images
    "stripped" and files left "unchanged" because their format is not supported, and of images
    that lost data stored after the image itself ("trailing", see ``metadata.tally``).
    """
    from . import sharecopy
    receipt = sharecopy.Receipt()
    stats = stats if stats is not None else {}
    chk = _Checker(cancel, progress)
    validate_options(opts)
    paths, out_dir = check_sources(paths, out_dir)

    now = int(time.time())
    strip = opts.strip_metadata
    if len(paths) == 1 and paths[0].is_file():
        src_path = paths[0]
        kind, name = "file", src_path.name
        total = src_path.stat().st_size
        meta_extra = {"size": total, "mtime": int(src_path.stat().st_mtime)}
        opener = lambda: open(src_path, "rb")  # noqa: E731
        if strip:
            meta_extra.pop("mtime")
            plan = metadata.plan_for(src_path)
            metadata.tally(stats, plan)
            if plan is not None:
                total = meta_extra["size"] = plan.size
                opener = lambda: metadata.PlanReader(src_path, plan.plan)  # noqa: E731
    elif len(paths) == 1:
        kind, name = "dir", paths[0].name
        total = _tree_size(paths[0])
        meta_extra = {}
        opener = lambda: _TarStream([(paths[0], paths[0].name)], strip, stats)  # noqa: E731
    else:
        kind = "bundle"
        name = bundle_name or time.strftime("Locksmith bundle %Y-%m-%d %H.%M")
        total = sum(_tree_size(p) for p in paths)
        meta_extra = {"items": len(paths)}
        opener = lambda: _TarStream([(p, p.name) for p in paths], strip, stats)  # noqa: E731

    if opts.armor and total > MAX_ARMOR_INPUT:
        raise armor_too_large()
    codec_id = _codec_for(opts, paths)
    meta = {"name": name, "kind": kind, "comp": codec_id, **_created(opts, now), **meta_extra, **_option_meta(opts)}

    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / _output_name(opts, name)
    tmp = temp_path(out_dir)

    head = _build_header(opts, meta, chk)
    try:
        with opener() as src:
            if opts.armor:
                buf = io.BytesIO()
                _encrypt_stream(src, total, buf, head, opts, codec_id, chk, max_input=MAX_ARMOR_INPUT)
                data = armor(buf.getvalue()).encode()
                receipt.update(data)
                write_private(tmp, data)
            else:
                with create_private(tmp) as out:
                    _encrypt_stream(src, total, receipt.writer(out), head, opts, codec_id, chk)
                    out.flush()
                    os.fsync(out.fileno())
        if verify:
            _verify_written(tmp, head, meta, opts, chk)
        chk.report(1.0, "Done")
        target = publish_new(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    fsync_dir(out_dir)
    receipt.remember(target)
    return target


def _verify_written(path: Path, head: _Written, meta: dict, opts: EncryptOptions, chk: _Checker):
    """Read a freshly written file back and authenticate every chunk with the
    in-memory keys, proving the bytes on disk decrypt (and that a signature verifies)."""
    with _open_source(path) as f:
        total = f.seek(0, os.SEEK_END)
        f.seek(0)
        if f.read(len(head.preamble)) != head.preamble:
            raise LocksmithError("Verification failed: the header on disk does not match.")
        f.seek(0)
        parsed, raw, fmt = _read_header(f)
        sub = _Checker(chk.cancel, lambda frac, _stage: chk.report(frac, "Verifying"))
        keys = head.keys
        if opts.password or opts.keyfile:
            keys = _unlock(parsed, raw, DecryptKeys(opts.password, opts.keyfile), sub, fmt)
        digest, sig = _decrypt_stream(f, total, parsed, raw, keys, _read_meta(parsed, keys), _NullWriter(), opts.threads, sub)
    if bool(sig) != (opts.signer is not None):
        raise LocksmithError("Verification failed: the signature is missing or unexpected.")
    if sig and signing.check_locked(sig, raw, digest, [signing.public_key(opts.signer)]).key is None:
        raise LocksmithError("Verification failed: the signature does not verify.")


def _signature_status(sig: bytes, raw: bytes, digest: bytes, keys: DecryptKeys) -> signing.LockedSignature | None:
    """Check a decrypted file's signature, if it has one, with the keys the reader trusts.
    An invalid signature raises SignatureError: callers then show and keep nothing."""
    return signing.check_locked(sig, raw, digest, keys.verifiers) if sig else None


class _NullWriter(io.RawIOBase):
    def writable(self):
        return True

    def write(self, b):
        return len(b)


def encrypt_bytes(data: bytes, opts: EncryptOptions, name: str = "message.txt",
                  kind: str = "text") -> bytes:
    # decrypt_bytes refuses more than this, so every message written here can be read.
    if len(data) > MAX_ARMOR_INPUT:
        raise LocksmithError(f"Messages are limited to {MAX_ARMOR_INPUT >> 20} MiB. "
                             "Encrypt larger content as a file.")
    chk = _Checker(None, None)
    codec_id = _codec_for(opts, [])
    meta = {"name": name, "kind": kind, "comp": codec_id, **_created(opts, int(time.time())),
            "size": len(data), **_option_meta(opts)}
    head = _build_header(opts, meta, chk)
    out = io.BytesIO()
    _encrypt_stream(io.BytesIO(data), len(data), out, head, opts, codec_id, chk)
    return out.getvalue()


# ── armor ────────────────────────────────────────────────────────────────────

def armor(blob: bytes) -> str:
    body = base64.b64encode(blob).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join([ARMOR_BEGIN, *lines, ARMOR_END]) + "\n"


def dearmor(text: str) -> bytes:
    if len(text) > MAX_ARMOR_TEXT:
        raise LocksmithError(f"Armored text over {MAX_ARMOR_TEXT >> 20} MiB is not supported.")
    text = text.strip()
    start, end = text.find(ARMOR_BEGIN), text.find(ARMOR_END)
    if start != 0 or end < start or end + len(ARMOR_END) != len(text):
        raise CorruptedError("No Locksmith message found in the text.")
    body = re.sub(r'\s+', '', text[start + len(ARMOR_BEGIN):end])
    try:
        return base64.b64decode(body, validate=True)
    except ValueError as e:
        raise CorruptedError("The armored text is damaged.") from e


def is_armored(path: Path) -> bool:
    with open(path, "rb") as f:
        head = f.read(64).lstrip()
    return head.startswith(ARMOR_BEGIN.encode())


def _open_source(path: Path) -> BinaryIO:
    from .tools import open_regular
    src = open_regular(path)
    try:
        head = src.read(64)
        src.seek(0)
        if head.lstrip().startswith(ARMOR_BEGIN.encode()):
            if os.fstat(src.fileno()).st_size > MAX_ARMOR_TEXT:
                raise LocksmithError('Armored file exceeds the supported size.')
            data = src.read(MAX_ARMOR_TEXT + 1)
            if len(data) > MAX_ARMOR_TEXT:
                raise LocksmithError('Armored file exceeds the supported size.')
            src.close()
            return io.BytesIO(dearmor(data.decode('utf-8', errors='replace')))
        return src
    except BaseException:
        src.close()
        raise


# ── decryption ───────────────────────────────────────────────────────────────

def decrypt_path(path: Path, out_dir: Path | None, keys: DecryptKeys, threads: int = 0,
                 progress: Progress | None = None,
                 cancel: threading.Event | None = None) -> DecryptResult:
    chk = _Checker(cancel, progress)
    path = Path(path)
    out_dir = Path(out_dir) if out_dir else path.parent

    with _open_source(path) as f:
        total = f.seek(0, os.SEEK_END)
        f.seek(0)
        header, raw, fmt = _read_header(f)
        k = _unlock(header, raw, keys, chk, fmt)
        meta = _read_meta(header, k)
        res = _decrypt_into(f, total, header, raw, k, meta, out_dir, path.stem, threads, chk, keys)
    sig = res.signature
    mark_output(path, res.path, trusted=sig is not None and sig.verified and sig.key in keys.trusted)
    chk.report(1.0, "Done")
    return res


def decrypt_pasted(blob: bytes, out_dir: Path, keys: DecryptKeys, threads: int = 0,
                   progress: Progress | None = None,
                   cancel: threading.Event | None = None) -> DecryptResult:
    """Open a pasted message (already dearmored). Text stays in memory, in ``data``. Files
    and folders are written to ``out_dir`` exactly as ``decrypt_path`` writes them, and
    marked as coming from the internet on Windows: pasted text comes from someone else.
    Content is capped at MAX_ARMOR_INPUT, as for every in-memory message."""
    chk = _Checker(cancel, progress)
    f = io.BytesIO(blob)
    header, raw, fmt = _read_header(f)
    k = _unlock(header, raw, keys, chk, fmt)
    meta = _read_meta(header, k)
    if meta.get("kind", "file") == "text":
        out = io.BytesIO()
        digest, sig = _decrypt_stream(f, len(blob), header, raw, k, meta, out, 1, chk, max_output=MAX_ARMOR_INPUT)
        signature = _signature_status(sig, raw, digest, keys)
        return DecryptResult(None, meta, out.getvalue(), signature=signature, intent=_intent(meta, signature, k, keys),
                             opened_with_key=k.opened_by is not None)
    res = _decrypt_into(f, len(blob), header, raw, k, meta, Path(out_dir), "decrypted", threads, chk, keys,
                        max_output=MAX_ARMOR_INPUT)
    mark_untrusted(res.path)
    chk.report(1.0, "Done")
    return res


def _decrypt_into(f: BinaryIO, total: int, header: dict, raw: bytes, k: _Keys, meta: dict, out_dir: Path,
                  fallback_name: str, threads: int, chk: _Checker, keys: DecryptKeys,
                  max_output: int | None = None) -> DecryptResult:
    """Decrypt the frames after the header into ``out_dir``, creating it if needed: a file
    is moved into place under its sanitised name, a folder or bundle is extracted (a
    folder's top level unwrapped). Nothing is in place until every frame authenticated
    and any signature verified."""
    if meta.get("kind") in ("dir", "bundle"):
        _check_tarfile()   # before decrypting anything
    out_dir.mkdir(parents=True, exist_ok=True)
    name = safe_name(meta.get("name") or fallback_name)
    tmp = temp_path(out_dir)
    skipped: list[str] = []
    space = _DiskGuard(out_dir)
    with scratch.tracked(tmp):  # removed on the next start if this run is killed
        try:
            with create_private(tmp) as out:
                digest, sig = _decrypt_stream(f, total, header, raw, k, meta, out, threads, chk,
                                              max_output=max_output, space=space)
                out.flush()
                os.fsync(out.fileno())
            signature = _signature_status(sig, raw, digest, keys)   # raises (and removes tmp) if invalid
            kind = meta.get("kind", "file")
            if kind in ("dir", "bundle"):
                chk.report(None, "Extracting")
                target = out_dir / name
                staging = out_dir / f".locksmith-{secrets.token_hex(6)}"
                with scratch.tracked(staging):
                    ext = extract_archive(tmp, staging, space=space, confine_to_top=kind == "dir")
                    try:
                        inner = staging
                        if kind == "dir":
                            inner = next((e for e in staging.iterdir() if safe_name(e.name) == name
                                          and not e.is_symlink() and e.is_dir()), staging)
                        # Validate in the actual publication root after every member exists.
                        final_root = inner.resolve(strict=True)
                        pruned = {inner}   # folders to sync so a removed link can't return after a crash
                        for root, dirs, files in os.walk(inner, followlinks=False):
                            for leaf in dirs + files:
                                link = Path(root, leaf)
                                if link.is_symlink():
                                    # A path that leaves and re-enters the staging root could
                                    # resolve differently after rename. Check each prefix.
                                    prefix = link.parent
                                    for part in Path(os.readlink(link)).parts:
                                        prefix = prefix / part
                                        try:
                                            confined = prefix.resolve(strict=False).is_relative_to(final_root)
                                        except (OSError, RuntimeError):
                                            confined = False
                                        if not confined:
                                            link.unlink()
                                            pruned.add(link.parent)
                                            ext.skipped.append(link.relative_to(staging).as_posix())   # archive name
                                            break
                        if inner != staging:
                            if os.name == 'nt':
                                from .winprivate import protect_directory
                                protect_directory(inner)
                            else:
                                os.chmod(inner, 0o700)
                        for folder in pruned:
                            fsync_dir(folder)
                        target = publish_new(inner, target)
                        if inner != staging:
                            ext.skipped += sorted(e.name for e in staging.iterdir())
                    finally:
                        if staging.exists():
                            scratch.discard(staging)
                skipped = ext.skipped
                tmp.unlink(missing_ok=True)
            else:
                target = out_dir / name
                mtime = meta.get("mtime")
                if isinstance(mtime, int) and not isinstance(mtime, bool):
                    try:
                        os.utime(tmp, (time.time(), mtime))
                    except (OverflowError, OSError, ValueError):
                        pass
                target = publish_new(tmp, target)
            fsync_dir(out_dir)
        except BaseException:
            scratch.discard(tmp)   # plaintext, perhaps of a file whose signature failed: shredded
            raise
    return DecryptResult(target, meta, skipped=skipped, signature=signature,
                         intent=_intent(meta, signature, k, keys), opened_with_key=k.opened_by is not None)


def decrypt_bytes(blob: bytes, keys: DecryptKeys) -> DecryptResult:
    chk = _Checker(None, None)
    f = io.BytesIO(blob)
    header, raw, fmt = _read_header(f)
    k = _unlock(header, raw, keys, chk, fmt)
    meta = _read_meta(header, k)
    out = io.BytesIO()
    digest, sig = _decrypt_stream(f, len(blob), header, raw, k, meta, out, 1, chk, max_output=MAX_ARMOR_INPUT)
    signature = _signature_status(sig, raw, digest, keys)
    return DecryptResult(None, meta, out.getvalue(), signature=signature, intent=_intent(meta, signature, k, keys),
                         opened_with_key=k.opened_by is not None)


def safe_name(name) -> str:
    """Make a received file name safe to create. Besides staying inside the output
    folder, it drops control and invisible formatting characters (a right-to-left
    override, U+202E, can make "photo\u202egpj.exe" display as "photoexe.jpg") and
    leading dots, so a sender cannot plant hidden files such as .bash_profile or .ssh.
    Lone surrogates are dropped too: a name that isn't valid UTF-8 on Linux ("caf\\xe9.txt")
    is stored with them, and they can't be encoded again."""
    if not isinstance(name, str):
        return "decrypted"
    name = "".join(ch for ch in name if unicodedata.category(ch) not in ("Cc", "Cf", "Cs"))
    name = os.path.basename(name.replace("\\", "/")).strip()
    name = re.sub(r"^[.\s]+", "", name)
    # 240 bytes leaves room for a " (n)" suffix within the usual 255-byte limit.
    name = name.encode()[:240].decode(errors="ignore")
    name = portable_name(name) if name not in ("", ".", "..") else "decrypted"
    return name if name not in ("", ".", "..") else "decrypted"


def _extracted_key(dest: str, name: str, fold: bool) -> str:
    """Identify the file an archive member would be written to. The folder part is
    resolved as it stands on disk, so a path through an extracted folder link matches
    the real path. ``fold``: the destination ignores case, so names are compared without it."""
    parent, leaf = os.path.split(os.path.normpath(name))
    key = os.path.join(os.path.realpath(os.path.join(dest, parent)), leaf)
    return key.casefold() if fold else key


def _ignores_case(folder: Path) -> bool:
    """Whether names in ``folder`` are compared without case: Windows, but also FAT and
    exFAT drives and casefolded ext4 folders on Linux. Probed by creating a file and looking
    for its upper-case name. If the probe fails, assume it does: that only reports names
    differing in case as collisions, never lets one overwrite another."""
    if IS_WINDOWS:
        return True
    probe = folder / f".locksmith-case-{secrets.token_hex(6)}"
    try:
        os.close(open_new(probe))
    except OSError:
        return True
    try:
        return os.path.lexists(folder / probe.name.upper())
    finally:
        try:
            probe.unlink()
        except OSError:
            pass


def _name_too_long(part: str) -> bool:
    """A path component the file system can't create: over 255 bytes (Linux) or 255 UTF-16
    units (Windows). A name made on one may be valid there and too long here."""
    if IS_WINDOWS:
        return len(part.encode("utf-16-le", "surrogatepass")) // 2 > 255
    return len(os.fsencode(part)) > 255


# Long names, link targets and PAX records are a few KB at most. tarfile reads such a
# header into memory whole, whatever size it declares, so a compressed archive could
# otherwise expand one into gigabytes of memory.
MAX_ARCHIVE_HEADER = 1 << 20
_HEADER_TYPES = (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
                 tarfile.SOLARIS_XHDTYPE)
_SPARSE = "The archive inside the file holds a sparse file, which Locksmith never writes."


class _BoundedTarInfo(tarfile.TarInfo):
    """Refuses oversized metadata headers and sparse members before tarfile reads them.
    Locksmith never writes sparse members (tarfile cannot), and their maps are read
    without limit, so only a crafted archive has them."""

    def _proc_member(self, tar):
        tar._locksmith_headers = getattr(tar, '_locksmith_headers', 0) + 1
        if tar._locksmith_headers > 2 * MAX_ARCHIVE_MEMBERS + 16:   # a member and its PAX header
            raise CorruptedError('Too many archive headers.')
        if self.type in _HEADER_TYPES:
            if not 0 <= self.size <= MAX_ARCHIVE_HEADER:
                raise CorruptedError("The archive inside the file is damaged (an oversized header).")
            tar._locksmith_metadata = getattr(tar, '_locksmith_metadata', 0) + self.size
            if tar._locksmith_metadata > MAX_ARCHIVE_NAMES:
                raise CorruptedError('Archive metadata exceeds the limit.')
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise CorruptedError(_SPARSE)
        member = super()._proc_member(tar)
        if member.sparse is not None:  # sparse formats 0.0 and 0.1, declared in a PAX header
            raise CorruptedError(_SPARSE)
        return member

    def _proc_gnusparse_10(self, next, pax_headers, tar):  # noqa: A002 (tarfile's signature)
        # Format 1.0 reads its map from the member's data, as many numbers as it declares.
        raise CorruptedError(_SPARSE)


def _check_tarfile(version: tuple = sys.version_info[:3]):
    """Refuse to unpack folders where Python's tarfile "data" filter has known bypasses that let a
    crafted archive write outside the output folder (CVE-2025-4517 and related, fixed in 3.12.11,
    3.13.4 and 3.14.0). Only running from source can hit this: the builds bundle a fixed Python."""
    if version < (3, 12, 11) or (3, 13) <= version < (3, 13, 4):
        raise LocksmithError(f"This Python ({'.'.join(map(str, version))}) can't unpack folders safely. Update it "
                             "to 3.12.11, 3.13.4, 3.14 or later to decrypt folders.")


def _inside_top(dest: str, member: tarfile.TarInfo) -> bool:
    """Whether a symlink resolves inside its own top-level folder. A folder is extracted into a staging
    folder and then only its top-level folder is moved out, to the same depth: a link checked against the
    staging folder alone, such as "photos/ssh -> ../.ssh", would then point beside the kept folder, into
    the output folder (audit B1)."""
    top = os.path.realpath(os.path.join(dest, member.name.split("/")[0]))
    target = os.path.realpath(os.path.join(dest, os.path.dirname(member.name), member.linkname))
    try:
        return os.path.commonpath([top, target]) == top
    except ValueError:   # different drives
        return False


def extract_archive(archive: Path, dest: Path, space: _DiskGuard | None = None,
                    confine_to_top: bool = False) -> Extraction:
    """Extract with the tarfile "data" filter, one member at a time. Members the filter
    rejects (such as links pointing outside the folder, or device files), names the file
    system can't hold and members that fail to be created are skipped and reported instead
    of aborting, so one odd entry cannot make a whole folder unrecoverable. A damaged
    archive, a full disk or ``space`` running out stops everything. Everything extracted is
    then fsynced. ``confine_to_top``: only one top-level folder is kept (a "dir" archive), so a
    link inside one must point inside that folder, not just inside ``dest``."""
    _check_tarfile()
    result = Extraction()
    skipped = result.skipped
    extracted: dict[str, bool] = {}  # _extracted_key -> is a folder
    current: dict = {}               # the member being extracted: where it goes

    def keep_safe(member, path):
        name = member.name
        # On Windows, a name such as "a:b" would write into an NTFS alternate data
        # stream and "CON" is a device: skip anything Windows cannot create safely.
        if IS_WINDOWS and any(windows_unsafe(part) for part in name.split("/") if part):
            skipped.append(name)
            return None
        # No file system accepts a NUL in a name; the filter's path checks would raise.
        if "\x00" in name or "\x00" in (member.linkname or ""):
            skipped.append(name.replace("\x00", "\\0"))
            return None
        if (any(part in ("", ".", "..") or _name_too_long(part) for part in name.split("/"))
                or IS_WINDOWS and "\\" in name):
            skipped.append(name)
            return None
        try:
            member = tarfile.data_filter(member, path)
        except tarfile.FilterError:
            skipped.append(name)
            return None
        if confine_to_top and member.issym() and "/" in member.name and not _inside_top(path, member):
            skipped.append(name)
            return None
        # A later member must never replace an earlier one: an exact duplicate, a name
        # differing only in case where the destination ignores case (Notes.txt, notes.txt),
        # or a path through a folder link. The first is kept and the collision reported.
        # A folder listed twice just merges, overwriting nothing.
        key = _extracted_key(path, member.name, fold)
        if key in extracted and not (extracted[key] and member.isdir()):
            skipped.append(name)
            return None
        extracted[key] = member.isdir()
        if member.name != name:  # e.g. a leading "/" stripped
            result.renamed.append(name)
        # Owner only, like a decrypted file: the archived modes (often 0755/0644) would let
        # other users read the plaintext wherever the output folder is reachable.
        if member.isdir():
            member = member.replace(mode=0o700, deep=False)
        elif (member.isreg() or member.islnk()) and member.mode is not None:
            member = member.replace(mode=member.mode & 0o700, deep=False)
        if not current:   # tarfile calls this again for a hard link's target; the member itself comes first
            current.update(path=os.path.join(path, member.name), member=member)
        return member

    if sys.platform == "win32":
        from .winprivate import create_file
        create_file(os.path.abspath(dest), directory=True)
    else:
        dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    fold = _ignores_case(dest)
    folders = []
    try:
        with tarfile.open(archive, "r:", tarinfo=_BoundedTarInfo) as tar:
            name_budget = MAX_ARCHIVE_NAMES
            for count, member in enumerate(tar, 1):
                name_budget -= len(member.name) + len(member.linkname) + sum(len(k) + len(v) for k, v in member.pax_headers.items())
                if count > MAX_ARCHIVE_MEMBERS or name_budget < 0 or member.name.count("/") > MAX_ARCHIVE_DEPTH:
                    raise LocksmithError("The archive inside the file holds more items, or deeper folders, than "
                                         "Locksmith extracts.")
                if space is not None and member.isreg():
                    space.need(member.size)
                current.clear()
                try:
                    # Folders get their times at the end, as extractall does: extracting
                    # what is inside would change them.
                    tar.extract(member, dest, set_attrs=not member.isdir(), filter=keep_safe)
                except (OSError, UnicodeEncodeError) as e:
                    if isinstance(e, OSError) and e.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)):
                        raise
                    skipped.append(member.name)
                    target = current.get("path")
                    if target and not os.path.isdir(target) and os.path.lexists(target):
                        os.unlink(target)   # a partly written file
                    continue
                if current.get("member") is not None and current["member"].isdir():
                    folders.append(current["member"])
            for info in sorted(folders, key=lambda m: m.name, reverse=True):
                folder = os.path.join(dest, info.name)
                try:
                    if stat.S_ISDIR(os.lstat(folder).st_mode):   # chmod would follow a link
                        tar.utime(info, folder)
                        tar.chmod(info, folder)
                except (OSError, tarfile.ExtractError):
                    pass
    except LocksmithError:
        scratch.discard(dest)
        raise
    except (tarfile.TarError, OSError, ValueError, RecursionError) as e:
        # ValueError: values tarfile itself cannot handle in a crafted header.
        scratch.discard(dest)
        raise LocksmithError(f"Could not unpack the archive: {e}") from e
    fsync_tree(dest)
    return result


def verify_path(path: Path, keys: DecryptKeys, threads: int = 0,
                progress: Progress | None = None,
                cancel: threading.Event | None = None) -> DecryptResult:
    """Authenticate every chunk, and any signature, without writing any plaintext to disk."""
    chk = _Checker(cancel, progress)
    with _open_source(Path(path)) as f:
        total = f.seek(0, os.SEEK_END)
        f.seek(0)
        header, raw, fmt = _read_header(f)
        k = _unlock(header, raw, keys, chk, fmt)
        meta = _read_meta(header, k)
        digest, sig = _decrypt_stream(f, total, header, raw, k, meta, _NullWriter(), threads, chk)
    signature = _signature_status(sig, raw, digest, keys)
    chk.report(1.0, "Verified")
    return DecryptResult(None, meta, signature=signature, intent=_intent(meta, signature, k, keys),
                         opened_with_key=k.opened_by is not None)


# ── changing who can open a file ─────────────────────────────────────────────

@dataclass
class AccessChange:
    """How ``change_access`` rewrites a file's key slots. The data is never re-encrypted."""
    set_password: bool = False      # replace every password slot with ``password``/``keyfile`` (none: remove them)
    password: str | None = None
    keyfile: str | None = None
    kdf: str = "argon2id"
    preset: str = "balanced"
    replace_recipients: bool = False   # drop every recipient slot (decoys included) before adding
    add_recipients: list[bytes] = field(default_factory=list)
    hide_recipients: bool = False      # round the recipient slots up to 8, 16, 32 or 64 with decoys
    # Keys that may already be among the file's recipients (saved contacts). RSA decoys are made for one of
    # them when its size fits: one for a throwaway key can be told apart by anyone who has the real
    # recipient's key, since its ciphertext may exceed that key's modulus (audit B11).
    known_recipients: list[bytes] = field(default_factory=list)


@dataclass
class AccessResult:
    path: Path
    password_slots: int
    recipient_slots: int
    you_can_open: bool     # whether the keys used to open it (or the new password) still do


def _opens_any(header: dict, raw: bytes, fmt: Format, slots: list[dict], keys: DecryptKeys) -> bool:
    """Whether one of ``keys``' identities opens one of these recipient slots."""
    if not slots or not (keys.identities or keys.ssh):
        return False
    try:
        _unlock({**header, "slots": slots}, raw, DecryptKeys(identities=keys.identities, ssh=keys.ssh),
                _Checker(None, None), fmt)
    except WrongKeyError:
        return False
    return True


class LockoutError(LocksmithError):
    """The change would leave none of the keys that opened the file able to open it."""


def change_access(path: Path, keys: DecryptKeys, change: AccessChange, allow_lockout: bool = False,
                  progress: Progress | None = None, cancel: threading.Event | None = None) -> AccessResult:
    """Rewrite who can open a version 2 file: its password (and keyfile) and recipients.

    Only the key slots change (FORMAT.md §3): the commitment, the fixed header, the data and
    any signature stay byte for byte as they are. That also means a change revokes nothing:
    anyone who could open the file before may have kept its file key, which still opens
    every copy. Real revocation is encrypting the content again.

    Recipients aren't named in a file, so a recipient slot can't be told apart from another
    (or from a decoy): recipients can be added, or all of them replaced with a new list.
    Raises LockoutError, unless ``allow_lockout``, when the keys given would no longer open it."""
    chk = _Checker(cancel, progress)
    path = Path(path)
    if change.set_password:
        if change.kdf not in kdfmod.KDFS or change.preset not in kdfmod.PRESETS:
            raise LocksmithError("Unknown key derivation setting.")
        _check_keyfile(change.password, change.keyfile)
    adding = list(dict.fromkeys(change.add_recipients))
    _check_recipients(adding)
    from . import parity
    source_version = parity._version(path)
    side = path.with_name(path.name + parity.EXTENSION)
    previous = None
    armored = is_armored(path)
    with _open_source(path) as f:
        header, raw, fmt = _read_header(f)
        if fmt.version < 2:
            raise LocksmithError("This file uses format version 1, where every part of the file depends on its "
                                 "key slots. Decrypt it and encrypt it again to change who can open it.")
        start = f.tell()
        k = _unlock(header, raw, keys, chk, fmt)
        old = header["slots"]
        kept = [s for s in old if not ((s["t"] == "pw" and change.set_password)
                                       or (s["t"] != "pw" and change.replace_recipients))]
        new = list(kept)
        if change.set_password and (change.password or change.keyfile):
            chk.report(None, "Deriving key")
            new.append(_password_slot(change.password, change.keyfile, change.kdf, change.preset, k.dek, fmt))
        new += [_recipient_slot(rpk, k.dek, fmt) for rpk in adding]
        has_pw = any(s["t"] == "pw" for s in new)
        recipients = [s for s in new if s["t"] != "pw"]
        if change.hide_recipients and recipients:
            new += _decoy_slots(recipients, has_pw, [*adding, *change.known_recipients], fmt)
        if not new:
            raise LocksmithError("A file needs at least one way to open it: keep or set a password, or add a "
                                 "recipient.")
        if len(new) > MAX_SLOTS:
            raise LocksmithError(f"A file can have at most {MAX_SLOTS} ways to open it, counting the password as "
                                 f"one. This change needs {len(new)}.")
        own = {*(_Identity(r).public for r in keys.identities), *(s.public_raw for s in keys.ssh)}
        you_can_open = bool(
            (change.set_password and (change.password or change.keyfile))
            or own.intersection(adding)
            or (k.opened_by is None and not change.set_password)            # its password slot is kept
            or (k.opened_by is not None and not change.replace_recipients)   # its recipient slot is kept
            or _opens_any(header, raw, fmt, [s for s in kept if s["t"] != "pw"], keys))
        if not you_can_open and not allow_lockout:
            raise LockoutError("After this change, none of the passwords, keyfiles or unlocked identities used "
                               "here would open the file.")
        secrets.SystemRandom().shuffle(new)
        slots_raw = json.dumps(new, separators=(",", ":")).encode()
        if len(slots_raw) > MAX_HEADER:
            raise LocksmithError("The key slots would be too large to store.")
        preamble = fmt.magic + base64.b64decode(header["kc"]) + U32.pack(len(raw)) + raw + \
            U32.pack(len(slots_raw)) + slots_raw
        try:
            _read_header(io.BytesIO(preamble))   # the reader's rules, before anything is written
        except CorruptedError as e:
            raise LocksmithError("The change would make a file that can't be opened. Nothing was changed.") from e
        chk.check()
        if os.path.lexists(side):
            if is_link(side) or not side.is_file():
                raise LocksmithError('Move the neighboring .lpar aside before changing access.')
            rec = parity.read_recovery(side)
            rep = parity.check(path, side, progress=chk.report, cancel=chk.cancel)
            if not rep.intact or rec.sha256.hex() != rep.sha256 or rec.name != path.name:
                raise LocksmithError('The neighboring .lpar does not match this file. Move it aside first.')
            level = next(name for name, km in parity.LEVELS.items() if km == (rec.lay.k, rec.lay.m))
            previous = level, rep.versions[1]
        chk.report(None, "Saving")
        tmp = temp_path(path.parent)
        try:
            if armored:
                f.seek(start)
                write_private(tmp, armor(preamble + f.read()).encode())
            else:
                with create_private(tmp) as out:
                    out.write(preamble)
                    f.seek(start)
                    shutil.copyfileobj(f, out, 4 << 20)
                    out.flush()
                    os.fsync(out.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:   # the source is closed first: Windows can't replace an open file
        if parity._version(path) != source_version:
            raise LocksmithError('The source changed during the access update. Nothing replaced.')
        copy_zone_identifier(path, tmp)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    fsync_dir(path.parent)
    if previous is not None:
        level, version = previous
        try:
            parity.create(path, level, progress=chk.report, cancel=chk.cancel, previous=version)
        except (OSError, LocksmithError) as e:
            # A repair from the old sidecar would bring the old slots back, old password included. Remove
            # it, but only if it is still the one checked above (a restore by rename changes only ctime).
            removed = False
            try:
                if parity._version(side)[:-1] == version[:-1]:
                    side.unlink()
                    removed = True
            except OSError:
                pass
            if removed:
                raise LocksmithError("Who can open the file was changed, but its recovery data could not be made "
                                     "again, so the old recovery data was removed. Make new recovery data in "
                                     "Tools.") from e
            raise LocksmithError(f"Who can open the file was changed. {e} Old recovery data would restore the "
                                 "access you removed: don't keep it.") from e
    chk.report(1.0, "Done")
    return AccessResult(path, sum(s["t"] == "pw" for s in new), sum(s["t"] != "pw" for s in new), you_can_open)
