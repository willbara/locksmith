"""Post-quantum recipient profiles for the Locksmith format."""

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)

X25519_LEN = 32
SEED_LEN = 64
LEGACY_PRIVATE_LEN = X25519_LEN + SEED_LEN
TAGGED_PRIVATE_LEN = LEGACY_PRIVATE_LEN + 2
PRIVATE_SIZES = (X25519_LEN, LEGACY_PRIVATE_LEN, TAGGED_PRIVATE_LEN)


@dataclass(frozen=True)
class Kem:
    label: str
    slot: str
    tag: bytes
    public_len: int
    ciphertext_len: int
    private_key: type
    public_key: type

    @property
    def recipient_len(self) -> int:
        return X25519_LEN + self.public_len


ML_KEM_768 = Kem("ML-KEM-768", "x25519-mlkem768", b"", 1184, 1088, MLKEM768PrivateKey, MLKEM768PublicKey)
ML_KEM_1024 = Kem("ML-KEM-1024", "x25519-mlkem1024", b"\x00\x01", 1568, 1568, MLKEM1024PrivateKey, MLKEM1024PublicKey)

BY_SLOT = {kem.slot: kem for kem in (ML_KEM_768, ML_KEM_1024)}
BY_RECIPIENT_LEN = {kem.recipient_len: kem for kem in BY_SLOT.values()}
_BY_TAG = {kem.tag: kem for kem in BY_SLOT.values()}


def private_profile(raw: bytes) -> Kem | None:
    if len(raw) == X25519_LEN:
        return None
    if len(raw) in (LEGACY_PRIVATE_LEN, TAGGED_PRIVATE_LEN):
        kem = _BY_TAG.get(raw[LEGACY_PRIVATE_LEN:])
        if kem is not None:
            return kem
    raise ValueError("Invalid Locksmith private key profile")


def private_key(raw: bytes, profile: Kem):
    return profile.private_key.from_seed_bytes(raw[X25519_LEN:LEGACY_PRIVATE_LEN])
