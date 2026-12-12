"""Identities (your key pairs) and contacts (other people's public keys).

Classical identities use X25519. Hybrid identities have an additional ML-KEM key
and can sign with Ed25519 and ML-DSA. See docs/FORMAT.md §§9–10 and 13 for the
public and private encodings and the two hybrid profiles.
"""

from __future__ import annotations

import base64
import binascii
import copy
import functools
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import threading
import time
import unicodedata
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import age, kdf, pq, sshkeys
from .errors import LocksmithError, WrongKeyError
from .osutil import config_base, fsync_dir, legacy_config_base, open_new
from .sysenv import clean_env

PUBKEY_PREFIX = "locksmith1"         # classical X25519
HYBRID_PREFIX = "locksmith2"         # X25519 + ML-KEM-768
SIGNING_PREFIX = "locksmith3"        # X25519 + ML-KEM-768 + Ed25519 + ML-DSA-65
X25519_LEN = 32
MLKEM_PUBLIC_LEN = 1184
MLKEM_SEED_LEN = 64
ED25519_LEN = 32
MLDSA_PUBLIC_LEN = 1952
HYBRID_PUBLIC_LEN = X25519_LEN + MLKEM_PUBLIC_LEN
HYBRID_PRIVATE_LEN = X25519_LEN + MLKEM_SEED_LEN
VERIFY_LEN = ED25519_LEN + MLDSA_PUBLIC_LEN
SIGNING_PUBLIC_LEN = HYBRID_PUBLIC_LEN + VERIFY_LEN
VERIFY_87_LEN = ED25519_LEN + 2592
_ENCRYPTION_SIZES = {
    SIGNING_PUBLIC_LEN: HYBRID_PUBLIC_LEN,
    pq.ML_KEM_1024.recipient_len + VERIFY_87_LEN: pq.ML_KEM_1024.recipient_len,
}
PREFIXES = {
    X25519_LEN: PUBKEY_PREFIX,
    HYBRID_PUBLIC_LEN: HYBRID_PREFIX,
    SIGNING_PUBLIC_LEN: SIGNING_PREFIX,
    pq.ML_KEM_1024.recipient_len: "locksmith4",
    pq.ML_KEM_1024.recipient_len + VERIFY_87_LEN: "locksmith5",
}
_WORD_COUNTS = tuple((size + 4) // 2 for size in pq.PRIVATE_SIZES)
_PAPER_LENGTHS = tuple(((size + 4) * 8 + 4) // 5 for size in pq.PRIVATE_SIZES)
QR_FINGERPRINT = "LOCKSMITH3:FP:"    # a locksmith3 key's QR code holds only its hash


TPM_CREDENTIAL_NAME = "locksmith-identity"
IDENTITY_LABEL = b"locksmith/v1/identity"
SIGNING_LABEL = b"locksmith/v1/sig/"


def tpm_available() -> bool:
    """True if identities can be sealed to this machine's TPM 2.0 (via systemd-creds)."""
    if not shutil.which("systemd-creds"):
        return False
    try:
        return subprocess.run(["systemd-creds", "has-tpm2", "--quiet"], env=clean_env(),
                              capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _creds(args: list[str], data: bytes) -> bytes:
    try:
        r = subprocess.run(["systemd-creds", *args, f"--name={TPM_CREDENTIAL_NAME}", "-", "-"], input=data,
                           env=clean_env(), capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise LocksmithError(f"The TPM could not be used: {e}") from e
    if r.returncode != 0:
        raise LocksmithError("The TPM refused the request. The key may belong to another machine or "
                           "user, or the TPM was reset. Restore the identity from a backup.")
    return r.stdout


def tpm_seal(data: bytes) -> bytes:
    # host+tpm2: needs this machine's TPM *and* its root-only host key. The credential is
    # bound to the current user and TPM_CREDENTIAL_NAME. --tpm2-pcrs= (none) so firmware
    # or Secure Boot updates do not lock the key away.
    return _creds(["encrypt", "--user", "--with-key=host+tpm2", "--tpm2-pcrs="], data)


def tpm_unseal(blob: bytes) -> bytes:
    return _creds(["decrypt", "--user"], blob)


def is_hybrid(raw: bytes) -> bool:
    return kem_profile(raw) is not None or (
        len(raw) in (pq.LEGACY_PRIVATE_LEN, pq.TAGGED_PRIVATE_LEN)
        and _valid_private_encoding(raw))


def _valid_private_encoding(raw: bytes) -> bool:
    try:
        pq.private_profile(raw)
    except ValueError:
        return False
    return True


def kem_profile(public: bytes) -> pq.Kem | None:
    raw = encryption_part(public)
    return None if sshkeys.is_rsa_raw(raw) else pq.BY_RECIPIENT_LEN.get(len(raw))


def signing_keys(raw: bytes) -> tuple[Ed25519PrivateKey, MLDSA65PrivateKey | MLDSA87PrivateKey]:
    """The Ed25519 and ML-DSA keys derived from a hybrid private key (FORMAT.md §13).
    A classical key has none: a quantum computer could recover it from its public key,
    and with it any key derived from it."""
    if not _valid_private_encoding(raw) or len(raw) == X25519_LEN:
        raise LocksmithError("Only post-quantum identities can sign. Upgrade this identity on the Keys page "
                             "first.")

    def seed(name: bytes) -> bytes:
        return HKDF(hashes.SHA512(), 32, b"", SIGNING_LABEL + name).derive(raw)

    ed = Ed25519PrivateKey.from_private_bytes(seed(b"ed25519"))
    if pq.private_profile(raw) is pq.ML_KEM_1024:
        return ed, MLDSA87PrivateKey.from_seed_bytes(seed(b"ml-dsa-87"))
    return ed, MLDSA65PrivateKey.from_seed_bytes(seed(b"ml-dsa-65"))


def verify_key(raw: bytes) -> bytes:
    """The raw Ed25519 + ML-DSA-65 public keys of a hybrid private key."""
    ed, ml = signing_keys(raw)
    return ed.public_key().public_bytes_raw() + ml.public_key().public_bytes_raw()


def encryption_part(raw: bytes) -> bytes:
    """The part of a raw public key that files are encrypted to."""
    return raw[:_ENCRYPTION_SIZES[len(raw)]] if can_verify(raw) else raw


def can_verify(raw: bytes) -> bool:
    return len(raw) in _ENCRYPTION_SIZES


def qr_text(raw: bytes) -> str:
    """What a public key's QR code holds: the key, or only the hash of a locksmith3 key,
    which is too large for a QR code."""
    if can_verify(raw) or kem_profile(raw) is pq.ML_KEM_1024:
        return QR_FINGERPRINT + hashlib.sha256(raw).hexdigest().upper()
    return encode_public(raw)


def public_from_private(raw: bytes) -> bytes:
    """Derive the raw public key (classical or hybrid) from a raw private key."""
    profile = pq.private_profile(raw)
    pub = X25519PrivateKey.from_private_bytes(raw[:X25519_LEN]).public_key().public_bytes_raw()
    if profile is not None:
        pub += pq.private_key(raw, profile).public_key().public_bytes_raw()
    return pub


def config_dir() -> Path:
    path = config_base() / "locksmith"
    _move_legacy_config(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _move_legacy_config(path: Path):
    """Move the config folder of an older version from the roaming profile (Windows) to ``path``,
    so the keys stop being copied to the network with the profile."""
    legacy = legacy_config_base()
    old = legacy / "locksmith" if legacy is not None else None
    if old is None or old == path or not old.is_dir() or os.path.lexists(path):
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.replace(old, path)
    except OSError:   # another drive (a redirected profile): copy, then remove the roaming copy
        # Copied under another name and renamed once complete. A copy that failed halfway would
        # otherwise be taken for the moved folder on the next start, and show no keys.
        partial = path.with_name(path.name + ".moving")
        shutil.rmtree(partial, ignore_errors=True)
        try:
            shutil.copytree(old, partial)
            os.replace(partial, path)
        except BaseException:
            shutil.rmtree(partial, ignore_errors=True)
            raise
        shutil.rmtree(old, ignore_errors=True)


def write_secret_file(path: Path, data: str | bytes):
    """Atomically write a file that is never readable by other users, even briefly.
    An existing file (or symlink) at ``path`` is replaced, never written through."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = open_new(tmp)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
        if os.name == 'nt':
            from .winprivate import move
            move(tmp, path, replace=True)
        else:
            os.replace(tmp, path)
            if not fsync_dir(path.parent):
                raise OSError('File replaced, but directory sync failed. Reload before making further changes.')
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _norm(passphrase: str) -> bytes:
    return unicodedata.normalize("NFC", passphrase).encode()


def check_public(raw: bytes):
    """Reject keys that are the wrong size, low-order X25519 points, or malformed
    ML-KEM or ML-DSA keys, which would make encryption to them fail or be insecure."""
    if not isinstance(raw, bytes) or len(raw) not in PREFIXES:
        raise LocksmithError("That public key is not valid.")
    try:
        X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(raw[:X25519_LEN]))
    except ValueError:
        raise LocksmithError("That public key is not usable (low-order point).") from None
    profile = pq.BY_RECIPIENT_LEN.get(len(encryption_part(raw)))
    if profile is not None:
        if sshkeys.is_rsa_raw(encryption_part(raw)):
            raise LocksmithError("That public key has an ambiguous recipient encoding.")
        try:
            profile.public_key.from_public_bytes(raw[X25519_LEN:profile.recipient_len]).encapsulate()
        except ValueError:
            raise LocksmithError("That public key's post-quantum part is not valid.") from None
    if can_verify(raw):
        offset = len(encryption_part(raw))
        mldsa = MLDSA87PublicKey if profile is pq.ML_KEM_1024 else MLDSA65PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(raw[offset:offset + ED25519_LEN])
            mldsa.from_public_bytes(raw[offset + ED25519_LEN:])
        except ValueError:
            raise LocksmithError("That public key's signing part is not valid.") from None


def decode_recipient(text: str) -> bytes:
    """The key files are encrypted to, from a key someone shared: a Locksmith public key, an age
    recipient (age1… or age1pq1…), or an SSH Ed25519 or RSA public key (docs/FORMAT.md §3)."""
    if sshkeys.is_ssh_text(text):
        return sshkeys.parse_recipient(text).raw
    if age.is_recipient_text(text):
        return age.parse_recipient_key(text)   # the same keys as locksmith1 / locksmith2, written for age
    return decode_public(text)


def encode_public(raw: bytes) -> str:
    check = hashlib.sha256(raw).digest()[:4]
    return PREFIXES[len(raw)] + base64.urlsafe_b64encode(raw + check).decode().rstrip("=")


def decode_public(text: str) -> bytes:
    text = "".join(text.split())
    return _decode_public(text)


@functools.lru_cache(maxsize=256)
def _decode_public(text: str) -> bytes:
    found = [(size, prefix) for size, prefix in PREFIXES.items() if text.startswith(prefix)]
    if not found:
        raise LocksmithError("Locksmith public keys start with “locksmith1” through “locksmith5”.")
    size, prefix = found[0]
    body = text[len(prefix):]
    if len(body) > 4 * (size + 4):
        raise LocksmithError("That public key is not valid.")
    try:
        blob = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise LocksmithError("That public key is not valid.") from None
    raw, check = blob[:size], blob[size:]
    if len(raw) != size or len(check) != 4 or hashlib.sha256(raw).digest()[:4] != check:
        raise LocksmithError("That public key has a typo (checksum mismatch).")
    check_public(raw)
    return raw


# ── backups of a raw private key: words and Shamir shares ────────────────────
#
# Backup words are proquints: each 16 bits of the key become one pronounceable
# five-letter word (consonant, vowel, consonant, vowel, consonant). Two more words
# carry a checksum, so a typo is caught instead of restoring the wrong key. A
# classical key is 16 + 2 words, a post-quantum key 48 + 2. The words are the
# private key itself, without any passphrase.

_PQ_CONS, _PQ_VOW = "bdfghjklmnprstvz", "aiou"
_WORDS_LABEL = b"locksmith/v1/backup-words"
_SHARE_MAGIC = b"LSI1"   # identity shares split this prefix plus the raw private key


def _proquint(n: int) -> str:
    return (_PQ_CONS[n >> 12 & 15] + _PQ_VOW[n >> 10 & 3] + _PQ_CONS[n >> 6 & 15]
            + _PQ_VOW[n >> 4 & 3] + _PQ_CONS[n & 15])


def _unproquint(word: str) -> int | None:
    if len(word) != 5:
        return None
    n = 0
    for ch, alphabet, bits in zip(word, (_PQ_CONS, _PQ_VOW) * 2 + (_PQ_CONS,), (4, 2, 4, 2, 4), strict=True):
        i = alphabet.find(ch)
        if i < 0:
            return None
        n = n << bits | i
    return n


def _words_check(raw: bytes) -> bytes:
    return hashlib.sha256(_WORDS_LABEL + raw).digest()[:4]


def backup_words(raw: bytes) -> list[str]:
    if not _valid_private_encoding(raw):
        raise LocksmithError("That private key can't be written as backup words.")
    data = raw + _words_check(raw)
    return [_proquint(int.from_bytes(data[i:i + 2], "big")) for i in range(0, len(data), 2)]


def private_from_words(text: str) -> bytes:
    """The raw private key written as backup words, checked against its checksum."""
    words = text.lower().replace("-", " ").split()
    if len(words) not in _WORD_COUNTS:
        raise LocksmithError(f"Backup words come in sets of 18, 50 or 51. This has {len(words)}.")
    data = bytearray()
    for i, word in enumerate(words, 1):
        n = _unproquint(word)
        if n is None:
            raise LocksmithError(f"Word {i} (“{word[:12]}”) is not a backup word.")
        data += n.to_bytes(2, "big")
    raw, check = bytes(data[:-4]), bytes(data[-4:])
    if not secrets.compare_digest(_words_check(raw), check):
        raise LocksmithError("The words have a typo: their checksum doesn't match.")
    if not _valid_private_encoding(raw):
        raise LocksmithError("These words contain an unknown private key profile.")
    return raw


PAPER_PREFIX = "LOCKSMITH-ID1:"   # a paper backup's QR code (FORMAT.md §10)


def paper_qr_text(raw: bytes) -> str:
    """What a paper backup's QR code holds: the backup words' bytes (the raw private key and its
    checksum) in base32, which QR codes store compactly as alphanumeric text."""
    if not _valid_private_encoding(raw):
        raise LocksmithError("That private key can't be written on a paper backup.")
    return PAPER_PREFIX + base64.b32encode(raw + _words_check(raw)).decode().rstrip("=")


def is_paper_text(text: str) -> bool:
    return text.strip().upper().startswith(PAPER_PREFIX)


def private_from_paper(text: str) -> bytes:
    """The raw private key in a paper backup's QR code, checked against its checksum."""
    body = "".join(text.split())[len(PAPER_PREFIX):].upper()
    if not is_paper_text(text) or len(body) not in _PAPER_LENGTHS:
        raise LocksmithError("That QR code is not a complete Locksmith paper backup.")
    try:
        data = base64.b32decode(body + "=" * (-len(body) % 8))
    except (ValueError, binascii.Error):
        raise LocksmithError("That QR code is not a Locksmith paper backup.") from None
    raw, check = data[:-4], data[-4:]
    if not secrets.compare_digest(_words_check(raw), check):
        raise LocksmithError("The paper backup's checksum doesn't match: the code was misread or damaged.")
    if not _valid_private_encoding(raw):
        raise LocksmithError("This paper backup contains an unknown private key profile.")
    return raw


def identity_shares(raw: bytes, threshold: int, shares: int) -> list[str]:
    """Split a raw private key into Shamir shares that only restore as an identity."""
    from .tools import shamir_split
    if not _valid_private_encoding(raw):
        raise LocksmithError("That private key can't be split.")
    return shamir_split(_SHARE_MAGIC + raw, threshold, shares)


def is_identity_secret(secret: bytes) -> bool:
    """True for a secret recovered from identity shares (see ``identity_shares``)."""
    return secret.startswith(_SHARE_MAGIC) and _valid_private_encoding(secret[len(_SHARE_MAGIC):])


def private_from_shares(texts: list[str]) -> bytes:
    from .tools import shamir_combine
    secret = shamir_combine(texts)
    if not is_identity_secret(secret):
        raise LocksmithError("These shares hold a password or other secret, not an identity. "
                             "Combine them on the Share page.")
    return secret[len(_SHARE_MAGIC):]


FINGERPRINT_DIGITS = 32   # 128 bits; Locksmith 4 and earlier showed 20 (80 bits), now its first five groups


def fingerprint(raw: bytes) -> str:
    """A key's fingerprint: the first 32 hex digits of SHA-256(raw), in groups of four. 80 bits (the
    20 digits shown before) are below the level the rest of Locksmith aims for: a second preimage
    would give a key that passes the check as someone else's."""
    return group_hex(hashlib.sha256(raw).hexdigest())


def group_hex(digest_hex: str) -> str:
    h = digest_hex[:FINGERPRINT_DIGITS].upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


@dataclass
class Identity:
    name: str
    public: str               # encoded encryption key (locksmith1/2), which older versions read
    created: int
    private: str | None = None  # base64 raw key when not protected
    locked: dict | None = None  # passphrase-protected private key
    sealed: str | None = None   # TPM-sealed {"private": ...} or {"locked": ...}, base64
    sealed_locked: bool = False # whether the sealed content is passphrase protected
    # base64 Ed25519 + ML-DSA-65 public keys, so a locked or sealed identity can show its full
    # public key. Only a cache: derived again whenever the private key is unlocked, and
    # older versions drop it on save.
    verify: str | None = None
    pair_checked: bool = False  # local store only; never accepted from a backup

    @property
    def public_raw(self) -> bytes:
        """The key files are encrypted to."""
        return decode_public(self.public)

    @property
    def verify_raw(self) -> bytes | None:
        if not isinstance(self.verify, str):
            return None
        profile = kem_profile(self.public_raw)
        if profile is None:
            return None
        try:
            raw = base64.b64decode(self.verify, validate=True)
        except (ValueError, binascii.Error):
            return None
        return raw if len(raw) == (VERIFY_87_LEN if profile is pq.ML_KEM_1024 else VERIFY_LEN) else None

    @property
    def key_raw(self) -> bytes:
        """The full public key to share: with the verify keys once they are known."""
        return self.public_raw + (self.verify_raw or b"")

    @property
    def key_text(self) -> str:
        return encode_public(self.key_raw)

    @property
    def can_sign(self) -> bool:
        return self.is_post_quantum

    @property
    def is_locked(self) -> bool:
        return self.locked is not None or (self.sealed is not None and self.sealed_locked)

    @property
    def is_sealed(self) -> bool:
        return self.sealed is not None

    def unsealed(self) -> dict:
        """The storage form inside the TPM seal: {"private": ...} or {"locked": {...}}."""
        if not self.sealed:
            return {"private": self.private} if self.private else {"locked": self.locked}
        try:
            inner = json.loads(tpm_unseal(base64.b64decode(self.sealed, validate=True)))
        except (ValueError, binascii.Error):
            raise LocksmithError(f"The sealed key of “{self.name}” is damaged.") from None
        if not isinstance(inner, dict) or len(inner) != 1 or not ({"private", "locked"} & inner.keys()):
            raise LocksmithError(f"The sealed key of “{self.name}” is damaged.")
        return inner

    @property
    def is_post_quantum(self) -> bool:
        return is_hybrid(self.public_raw)

    def private_raw(self, passphrase: str | None = None) -> bytes:
        """Return the private key, checking it really belongs to this public key."""
        if self.is_locked and not passphrase:
            raise WrongKeyError(f"“{self.name}” is protected by a passphrase.")
        store = self.unsealed() if self.sealed else {"private": self.private, "locked": self.locked}
        if store.get("private"):
            try:
                raw = base64.b64decode(store["private"], validate=True)
            except (ValueError, binascii.Error, TypeError):
                raise LocksmithError(f"The private key of “{self.name}” is damaged.") from None
        elif store.get("locked"):
            raw = self._unlock(passphrase, store["locked"])
        else:
            raise LocksmithError(f"“{self.name}” has no private key.")
        self._check_pair(raw)
        self.pair_checked = True
        if len(raw) != X25519_LEN:
            self.verify = base64.b64encode(verify_key(raw)).decode()   # refresh the cache
        return raw

    def _unlock(self, passphrase: str, lk: dict) -> bytes:
        try:
            salt, nonce, ct = (base64.b64decode(lk[k], validate=True) for k in ("salt", "n", "c"))
            kdf_name, params = lk["kdf"], lk["p"]
        except (KeyError, TypeError, ValueError, binascii.Error):
            raise LocksmithError(f"The protected key of “{self.name}” is damaged.") from None
        if len(salt) != kdf.SALT_LEN or len(nonce) != 12 or len(ct) - 16 not in pq.PRIVATE_SIZES:
            raise LocksmithError(f"The protected key of “{self.name}” is damaged.")
        kdf.validate(kdf_name, params)
        kdf.check_budget([{'kdf': kdf_name, 'params': params}], ())
        # NFC first; fall back to the raw bytes in case a key was protected before
        # normalisation was added.
        attempts = [_norm(passphrase)]
        if passphrase.encode() != attempts[0]:
            attempts.append(passphrase.encode())
        for secret in attempts:
            key = kdf.derive(secret, salt, kdf_name, params)
            try:
                return AESGCM(key).decrypt(nonce, ct, IDENTITY_LABEL)
            except InvalidTag:
                continue
        raise WrongKeyError(f"Wrong passphrase for “{self.name}”.")

    def _check_pair(self, raw: bytes):
        try:
            derived = public_from_private(raw)
        except ValueError:
            raise LocksmithError(f"The private key of “{self.name}” is damaged.") from None
        if derived != self.public_raw:
            raise LocksmithError(f"The private key of “{self.name}” does not match its public key.")


@dataclass
class Contact:
    name: str
    public: str               # encoded public key, including any verify keys (locksmith3), or an SSH key line
    added: int
    # Set only when the user confirms they compared the fingerprint with the key's owner. Until then a
    # signature by this key is "claimed", never ✓: a pasted key can pair someone's encryption key with
    # anyone's signing keys, and nothing in the key itself shows otherwise (audit A1).
    checked: bool = False

    @property
    def ssh(self) -> sshkeys.SshRecipient | None:
        return sshkeys.parse_recipient(self.public) if sshkeys.is_ssh_text(self.public) else None

    @property
    def key_raw(self) -> bytes:
        ssh = self.ssh
        return ssh.raw if ssh else decode_public(self.public)

    @property
    def fingerprint(self) -> str:
        """The fingerprint its owner sees: SSH keys use SSH's own (as ``ssh-keygen -l`` prints it)."""
        ssh = self.ssh
        return ssh.fingerprint if ssh else fingerprint(self.key_raw)

    def fingerprint_matches(self, typed: str) -> bool:
        """Whether ``typed``, the fingerprint its owner read out or sent over another channel, is this key's.
        The whole fingerprint is needed, never a prefix: whoever makes a key can grind one whose first digits
        match (audit B9). Spaces don't matter, nor does case for hex. Also accepted: the text of the owner's
        key QR code, which holds the full SHA-256 of a locksmith3 key, or the whole key itself."""
        given = "".join(typed.split())
        if not given:
            return False
        if given.upper().startswith(QR_FINGERPRINT):
            return hmac.compare_digest(given[len(QR_FINGERPRINT):].upper().encode(),
                                       hashlib.sha256(self.key_raw).hexdigest().upper().encode())
        expected = "".join(self.fingerprint.split())
        if expected.startswith("SHA256:"):   # an SSH fingerprint: base64, so case matters
            expected, given = expected[7:], given.removeprefix("SHA256:")
        else:
            try:   # the whole public key, pasted from where its owner published it
                if decode_recipient(typed) == self.key_raw:
                    return True
            except LocksmithError:
                pass
            expected, given = expected.upper(), given.upper()
        return hmac.compare_digest(expected.encode(), given.encode())

    @property
    def kind(self) -> str:
        ssh = self.ssh
        if ssh:
            return f"{ssh.label}, classical"
        if self.can_verify:
            return "Post-quantum, verifies signatures"
        return "Post-quantum" if len(self.public_raw) > X25519_LEN else "Classical"

    @property
    def public_raw(self) -> bytes:
        """The key files are encrypted to."""
        return encryption_part(self.key_raw)

    @property
    def can_verify(self) -> bool:
        return can_verify(self.key_raw)


def _protect(raw: bytes, passphrase: str) -> dict:
    salt = kdf.new_salt()
    params = kdf.params_for("argon2id", "balanced")
    key = kdf.derive(_norm(passphrase), salt, "argon2id", params)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, raw, IDENTITY_LABEL)
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return {"kdf": "argon2id", "p": params, "salt": b64(salt), "n": b64(nonce), "c": b64(ct)}


def _assign(target, source):
    """Copy every dataclass field of ``source`` onto ``target`` in place."""
    for f in fields(target):
        setattr(target, f.name, getattr(source, f.name))


def _from_dict(cls, data):
    """Build a dataclass from stored JSON, ignoring unknown fields (from newer
    versions) and rejecting entries with missing or mistyped required fields."""
    if not isinstance(data, dict):
        raise TypeError
    known = {f.name for f in fields(cls)}
    obj = cls(**{k: v for k, v in data.items() if k in known})
    if not isinstance(obj.name, str) or not isinstance(obj.public, str):
        raise TypeError
    if cls is Identity:
        obj.pair_checked = obj.pair_checked is True
        if sum(x is not None for x in (obj.private, obj.locked, obj.sealed)) != 1:
            raise TypeError
        # A mistyped field would fail later, outside LocksmithError, and block every decrypt.
        if not (isinstance(obj.private, str | None) and isinstance(obj.sealed, str | None)
                and isinstance(obj.locked, dict | None) and isinstance(obj.sealed_locked, bool)):
            raise TypeError
        if not isinstance(obj.verify, str) or obj.verify_raw is None:
            obj.verify = None   # only a cache: a bad one is dropped, not a reason to reject the identity
        if can_verify(decode_public(obj.public)):
            raise TypeError     # an identity's stored public key is its encryption key
    when = obj.created if cls is Identity else obj.added
    if isinstance(when, bool) or not isinstance(when, int):
        raise TypeError
    if not 0 <= when < 1 << 33:
        # Only ever shown: a time no clock can format (a damaged or edited file) must not stop the
        # window from being built, and is no reason to reject the key.
        setattr(obj, "created" if cls is Identity else "added", 0)
    if cls is Contact and not isinstance(obj.checked, bool):
        obj.checked = False   # only a confirmation sets it: anything else reads as not checked
    decode_public(obj.public) if cls is Identity else decode_recipient(obj.public)
    return obj


def _transaction(method):
    """Save a private draft before exposing new state to UI readers. Preserve row identities."""
    @functools.wraps(method)
    def mutate(self, *args, **kwargs):
        with self._mutex:
            draft = copy.copy(self)
            originals = [*self.identities, *self.contacts]
            copies = {id(obj): replace(obj) for obj in originals}
            draft.identities = [copies[id(obj)] for obj in self.identities]
            draft.contacts = [copies[id(obj)] for obj in self.contacts]
            for arg in (*args, *kwargs.values()):
                if isinstance(arg, (Identity, Contact)) and id(arg) not in copies:
                    raise LocksmithError('This key is no longer in the store. Reload before editing.')
            result = method(draft, *(copies.get(id(a), a) for a in args),
                            **{k: copies.get(id(v), v) for k, v in kwargs.items()})
            back = {id(copies[id(obj)]): obj for obj in originals}
            for obj in originals:
                _assign(obj, copies[id(obj)])
            self.identities = [back.get(id(obj), obj) for obj in draft.identities]
            self.contacts = [back.get(id(obj), obj) for obj in draft.contacts]
            self._revision = draft._revision
            return back.get(id(result), result)
    return mutate


class KeyStore:
    def __init__(self, directory: Path | None = None):
        self.dir = directory or config_dir()
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.dir / "keys.json"
        self.identities: list[Identity] = []
        self.contacts: list[Contact] = []
        self.problem: str | None = None   # shown to the user when loading had trouble
        self._unreadable: dict[str, list] = {"identities": [], "contacts": []}
        self._mutex = threading.RLock()
        self._revision = None
        self.load()

    def load(self):
        """Load keys without ever discarding data. Entries that cannot be parsed are
        kept verbatim and written back on save; an unreadable file is backed up."""
        if not self.path.exists():
            return
        try:
            raw = self.path.read_bytes()
        except OSError as e:
            # Such as a keys.json left owned by root: show why, never crash the window. Saving reads the file
            # again first, so nothing is written over it while it stays unreadable.
            self.problem = (f"Your key file {self.path} could not be opened ({e.strerror or e}). Your keys were "
                            "not loaded. Fix its permissions, then restart Locksmith.")
            return
        try:
            self._revision = hashlib.sha256(raw).digest()
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, UnicodeDecodeError, RecursionError):
            backup = self.path.with_name(f"keys.json.unreadable-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(4)}")
            try:
                write_secret_file(backup, raw)
            except OSError as e:
                # Clear the revision, so save won't replace the original without a backup.
                self._revision = None
                self.problem = (f"Your key file is unreadable and its backup could not be saved "
                                f"({e.strerror or e}). The original is still at {self.path}.")
                return
            self.problem = (f"Your key file could not be read. A copy was kept at {backup}. "
                            "New keys will be saved to a fresh file.")
            return
        for key, cls, target in (("identities", Identity, self.identities),
                                 ("contacts", Contact, self.contacts)):
            entries = data.get(key, [])
            if not isinstance(entries, list):
                self._unreadable[key].append(entries)  # preserved verbatim on save
                continue
            for entry in entries:
                try:
                    target.append(_from_dict(cls, entry))
                except (TypeError, ValueError, LocksmithError):
                    self._unreadable[key].append(entry)
        for ident in self.identities:
            # Identities without a passphrase or TPM seal can always show their verify keys.
            if ident.private:
                try:
                    ident.private_raw()
                except LocksmithError:
                    ident.pair_checked = False   # never enable a damaged identity as an own recipient
        bad = sum(map(len, self._unreadable.values()))
        if bad:
            self.problem = (f"{bad} saved key{'s' if bad != 1 else ''} could not be read and "
                            f"{'were' if bad != 1 else 'was'} left untouched in keys.json.")

    def save(self):
        from .storelock import locked
        with self._mutex, locked(self.dir):
            data = {"identities": [asdict(i) for i in self.identities] + self._unreadable["identities"],
                    "contacts": [asdict(c) for c in self.contacts] + self._unreadable["contacts"]}
            encoded = json.dumps(data, indent=2).encode()
            try:
                current = hashlib.sha256(self.path.read_bytes()).digest()
            except FileNotFoundError:
                current = None
            except OSError as e:
                raise LocksmithError(f"Your key file {self.path} could not be opened ({e.strerror or e}). Nothing "
                                     "was saved.") from e
            if current != self._revision:
                raise LocksmithError("The key store changed on disk. Restart Locksmith before editing keys.")
            write_secret_file(self.path, encoded)
            self._revision = hashlib.sha256(encoded).digest()

    @_transaction
    def generate(self, name: str, passphrase: str | None = None, post_quantum: bool = True,
                 *, kem: pq.Kem = pq.ML_KEM_768) -> Identity:
        raw = X25519PrivateKey.generate().private_bytes_raw()
        if post_quantum:
            raw += secrets.token_bytes(pq.SEED_LEN) + kem.tag
        ident = Identity(name=name.strip() or "My key", public=encode_public(public_from_private(raw)),
                         created=int(time.time()))
        self._store_private(ident, raw, passphrase)
        self._remember_verify(ident, raw)
        return self._add(ident)

    def _add(self, ident: Identity) -> Identity:
        """Add a new identity and save it. Only called inside @_transaction, which keeps it out of the store
        if the save fails: an identity only in memory could be chosen as a recipient, and its private key
        would be gone after a restart."""
        self.identities.append(ident)
        self.save()
        return ident

    @_transaction
    def upgrade(self, ident: Identity, passphrase: str | None = None) -> Identity:
        """Add an ML-KEM key to a classical identity. The X25519 part is kept, so
        files already encrypted to it still open; the public key changes and should
        be shared again."""
        if ident.is_post_quantum:
            return ident
        was_locked, was_sealed = ident.is_locked, ident.is_sealed
        raw = ident.private_raw(passphrase) + secrets.token_bytes(pq.SEED_LEN)
        # A fresh copy with no stored key, so nothing of the old one is left beside the new. If the TPM
        # refuses the new seal or the save fails, @_transaction keeps the identity as it was.
        new = replace(ident, public=encode_public(public_from_private(raw)),
                      private=None, locked=None, sealed=None, sealed_locked=False)
        self._store_private(new, raw, passphrase if was_locked else None)
        self._remember_verify(new, raw)
        if was_sealed:
            self._seal(new)
        _assign(ident, new)
        self.save()
        return ident

    @_transaction
    def set_passphrase(self, ident: Identity, current: str | None, new: str | None) -> Identity:
        """Add, change or (``new`` None) remove an identity's passphrase. A TPM seal is kept."""
        raw = ident.private_raw(current)
        was_sealed = ident.is_sealed
        changed = replace(ident, private=None, locked=None, sealed=None, sealed_locked=False)
        self._store_private(changed, raw, new)
        if was_sealed:
            self._seal(changed)
        _assign(ident, changed)
        self.save()
        return ident

    @property
    def unprotected(self) -> list[Identity]:
        """Identities whose private key is stored as it is: no passphrase and no TPM seal."""
        return [i for i in self.identities if i.private is not None]

    @_transaction
    def seal(self, ident: Identity) -> Identity:
        """Seal an identity's stored key to this machine's TPM."""
        if not ident.is_sealed:
            self._seal(ident)
            self.save()
        return ident

    @_transaction
    def unseal(self, ident: Identity) -> Identity:
        """Remove TPM sealing, keeping the key (and any passphrase) portable again."""
        if ident.is_sealed:
            inner = ident.unsealed()
            ident.private, ident.locked = inner.get("private"), inner.get("locked")
            ident.sealed, ident.sealed_locked = None, False
            self.save()
        return ident

    @staticmethod
    def _seal(ident: Identity):
        inner = {"private": ident.private} if ident.private else {"locked": ident.locked}
        data = json.dumps(inner).encode()
        blob = tpm_seal(data)
        # Only drop the unsealed copy once the TPM has proven it can give it back.
        if not secrets.compare_digest(tpm_unseal(blob), data):
            raise LocksmithError("The TPM returned different data. Nothing was changed.")
        ident.sealed = base64.b64encode(blob).decode()
        ident.sealed_locked = ident.locked is not None
        ident.private = ident.locked = None

    @_transaction
    def remember_verify(self, ident: Identity, passphrase: str | None = None) -> Identity:
        """Unlock a hybrid identity once so its full public key (with verify keys) is known."""
        ident.private_raw(passphrase)
        self.save()
        return ident

    @staticmethod
    def _remember_verify(ident: Identity, raw: bytes):
        if len(raw) != X25519_LEN:
            ident.verify = base64.b64encode(verify_key(raw)).decode()

    @staticmethod
    def _store_private(ident: Identity, raw: bytes, passphrase: str | None):
        ident.pair_checked = True  # generated or derived from validated private bytes
        if passphrase:
            ident.locked = _protect(raw, passphrase)
        else:
            ident.private = base64.b64encode(raw).decode()

    def contact_with_encryption_key(self, raw: bytes) -> Contact | None:
        """The saved contact whose key encrypts to the same key as ``raw``, if any."""
        part = encryption_part(raw)
        return next((c for c in self.contacts if c.public_raw == part), None)

    @_transaction
    def mark_checked(self, contact: Contact) -> Contact:
        """Record that the user compared this contact's fingerprint with its owner."""
        contact.checked = True
        self.save()
        return contact

    @_transaction
    def add_contact(self, name: str, public_text: str) -> Contact:
        raw = decode_recipient(public_text)
        encoded = sshkeys.parse_recipient(public_text).text if sshkeys.is_ssh_text(public_text) else encode_public(raw)
        same = self.contact_with_encryption_key(raw)
        if same is not None:
            if same.public == encoded or (same.can_verify and not can_verify(raw)):
                raise LocksmithError(f"That key is already saved as “{same.name}”.")
            if same.can_verify:
                raise LocksmithError(self._FORGED.format(same.name))
            raise LocksmithError(f"“{same.name}” already has this key without its signing keys. Update that "
                                 "contact instead.")
        contact = Contact(name=name.strip() or "Contact", public=encoded, added=int(time.time()))
        self.contacts.append(contact)
        self.save()
        return contact

    _FORGED = ("This key encrypts to the same key as “{}” but has different signing keys, so it was not made "
               "by the same identity. It was not saved.")

    @_transaction
    def update_contact_key(self, contact: Contact, public_text: str) -> Contact:
        """Give a contact saved without signing keys its full locksmith3 key. Only the same
        encryption key is accepted. Nothing shows the signing keys belong to the same person (anyone
        can pair a contact's encryption key with their own signing keys), so the new fingerprint
        starts out unchecked, whatever was checked before."""
        raw = decode_public(public_text)
        if not can_verify(raw):
            raise LocksmithError("That key has no signing keys.")
        if encryption_part(raw) != contact.public_raw:
            raise LocksmithError(f"That is not a key of “{contact.name}”: it encrypts to a different key.")
        if contact.can_verify and contact.key_raw != raw:
            raise LocksmithError(self._FORGED.format(contact.name))
        contact.public = encode_public(raw)
        contact.checked = False
        self.save()
        return contact

    @_transaction
    def remove_identity(self, ident: Identity):
        self.identities.remove(ident)
        self.save()

    @_transaction
    def remove_contact(self, contact: Contact):
        self.contacts.remove(contact)
        self.save()

    def export_identity(self, ident: Identity, path: Path):
        """Write a portable backup. TPM-sealed keys are unsealed first, since a sealed
        key cannot be opened on any other machine."""
        data = asdict(ident)
        data.pop("pair_checked")
        data.pop("verify")   # derived from the private key; not part of the backup format
        if ident.is_sealed:
            inner = ident.unsealed()
            data.update(private=inner.get("private"), locked=inner.get("locked"), sealed=None,
                        sealed_locked=False)
        write_secret_file(Path(path), json.dumps({"locksmith-identity": 1, **data}, indent=2))

    @_transaction
    def import_identity(self, path: Path, passphrase: str | None = None) -> Identity:
        from .tools import read_text
        try:
            data = json.loads(read_text(Path(path), 64 << 10, "an identity backup"))
            if data.pop("locksmith-identity") != 1:
                raise ValueError
            ident = _from_dict(Identity, data)
            if ident.sealed is not None or bool(ident.private) == bool(ident.locked):
                raise ValueError
            if ident.locked is not None and not isinstance(ident.locked, dict):
                raise ValueError
        except (KeyError, ValueError, TypeError, AttributeError, LocksmithError, UnicodeDecodeError,
                RecursionError) as e:
            raise LocksmithError("That is not a valid Locksmith identity backup.") from e
        ident.verify = None   # never taken from the file: derived when the key is first unlocked
        ident.pair_checked = False
        ident.private_raw(passphrase)  # no recipient or trust entry until ownership is proven
        if any(i.public == ident.public for i in self.identities):
            raise LocksmithError("That identity is already imported.")
        return self._add(ident)

    @_transaction
    def restore(self, name: str, raw: bytes, passphrase: str | None = None) -> Identity:
        """Add an identity rebuilt from a raw private key (backup words or shares)."""
        try:
            public = encode_public(public_from_private(raw))
        except ValueError:
            raise LocksmithError("That is not a valid private key.") from None
        if any(i.public == public for i in self.identities):
            raise LocksmithError("That identity is already on this device.")
        ident = Identity(name=name.strip() or "Restored key", public=public, created=int(time.time()))
        self._store_private(ident, raw, passphrase)
        self._remember_verify(ident, raw)
        return self._add(ident)

    def unlocked_private_keys(self) -> list[bytes]:
        keys = []
        for ident in self.identities:
            if ident.is_locked:
                continue
            try:
                keys.append(ident.private_raw())
            except LocksmithError:
                continue  # a damaged identity must not block the others
        return keys
