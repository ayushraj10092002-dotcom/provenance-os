"""Deterministic cryptographic hashing, Ed25519 key management, and dual-signing utilities."""

import base64
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any, BinaryIO, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_SIGNING_PLACEHOLDER = "replace-with-secure-key-or-pem-path"
_JWT_PLACEHOLDER = "replace-with-strong-random-jwt-secret"
_MASTER_PLACEHOLDER = "replace-with-strong-master-encryption-secret"
_DEFAULT_DEV_KEYS_FILE = Path(__file__).resolve().parent.parent / ".provenance_dev_keys.json"

_cached_notary_key: Optional[Ed25519PrivateKey] = None
_cached_dev_secrets: Optional[dict[str, str]] = None


def resolve_dev_keys_file() -> Path:
    """Resolve key-vault file path, honoring PROVENANCE_DATA_DIR when configured."""
    data_dir = os.getenv("PROVENANCE_DATA_DIR", "").strip()
    if data_dir:
        resolved_dir = Path(data_dir).expanduser().resolve()
        resolved_dir.mkdir(parents=True, exist_ok=True)
        return resolved_dir / ".provenance_dev_keys.json"
    return _DEFAULT_DEV_KEYS_FILE


DEFAULT_MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MiB per file


class PayloadTooLargeError(ValueError):
    """Raised when an uploaded binary stream exceeds the configured byte limit."""


def compute_sha256(data: str) -> str:
    """Return the lowercase hexadecimal SHA-256 digest for a UTF-8 string."""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def compute_stream_sha256(
    file_obj: BinaryIO,
    chunk_size: int = 1024 * 1024,
    max_bytes: Optional[int] = DEFAULT_MAX_UPLOAD_BYTES,
) -> tuple[str, int]:
    """Stream raw binary bytes in fixed chunks with size bounds and return (sha256_hex, total_bytes)."""
    digest = hashlib.sha256()
    total_bytes = 0
    file_obj.seek(0)
    while True:
        chunk = file_obj.read(chunk_size)
        if not chunk:
            break
        total_bytes += len(chunk)
        if max_bytes is not None and total_bytes > max_bytes:
            raise PayloadTooLargeError(
                f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes."
            )
        digest.update(chunk)
    return digest.hexdigest(), total_bytes


def canonicalize_payload(payload: dict[str, Any]) -> str:
    """Serialize a dictionary into deterministic canonical JSON for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def extract_candidate_segments(text: str) -> list[str]:
    """Extract normalized non-empty lines and paragraphs for selective disclosure hashing."""
    candidates: list[str] = []
    seen: set[str] = set()

    stripped = text.strip()
    if stripped:
        candidates.append(stripped)
        seen.add(stripped)

    for block in text.split("\n\n"):
        cleaned_block = block.strip()
        if cleaned_block and cleaned_block not in seen:
            candidates.append(cleaned_block)
            seen.add(cleaned_block)

    for line in text.splitlines():
        cleaned_line = line.strip()
        if cleaned_line and cleaned_line not in seen:
            candidates.append(cleaned_line)
            seen.add(cleaned_line)

    return candidates


def compute_segment_hashes(
    content: str, disclosed_segments: Optional[list[str]] = None
) -> list[str]:
    """Compute unique SHA-256 digests for disclosed segments (or content lines if omitted)."""
    sources = (
        [seg.strip() for seg in disclosed_segments if seg and seg.strip()]
        if disclosed_segments
        else extract_candidate_segments(content)
    )
    hashes: list[str] = []
    seen: set[str] = set()
    for seg in sources:
        for sub in extract_candidate_segments(seg):
            digest = compute_sha256(sub)
            if digest not in seen:
                hashes.append(digest)
                seen.add(digest)
    return hashes


def compute_artifact_hash(
    title: str,
    content: str,
    creator_name: str,
    authoring_mode: str,
    parent_hash: Optional[str] = None,
) -> str:
    """Compute a deterministic SHA-256 digest for an artifact submission."""
    normalized_parent = parent_hash.strip() if parent_hash and parent_hash.strip() else None
    canonical_artifact = canonicalize_payload(
        {
            "title": title,
            "content": content,
            "creator_name": creator_name,
            "authoring_mode": authoring_mode,
            "parent_hash": normalized_parent,
        }
    )
    return compute_sha256(canonical_artifact)


def generate_block_hash(
    index: int,
    timestamp: str,
    artifact_hash: str,
    previous_hash: str,
    authoring_mode: str,
    creator_id: str,
    creator_name: str,
    creator_public_key: str,
) -> str:
    """Compute a deterministic SHA-256 digest representing a ledger block's contents."""
    canonical_block = canonicalize_payload(
        {
            "index": index,
            "timestamp": timestamp,
            "artifact_hash": artifact_hash,
            "previous_hash": previous_hash,
            "authoring_mode": authoring_mode,
            "creator_id": creator_id,
            "creator_name": creator_name,
            "creator_public_key": creator_public_key,
        }
    )
    return compute_sha256(canonical_block)


def _get_or_create_dev_secrets() -> dict[str, str]:
    """Load or create local random dev secrets so SQLite records survive restarts."""
    global _cached_dev_secrets
    if _cached_dev_secrets is not None:
        return _cached_dev_secrets

    dev_keys_file = resolve_dev_keys_file()
    if dev_keys_file.is_file():
        _cached_dev_secrets = json.loads(dev_keys_file.read_text(encoding="utf-8"))
        return _cached_dev_secrets

    generated = {
        "notary_private_hex": Ed25519PrivateKey.generate()
        .private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        .hex(),
        "jwt_secret": secrets.token_urlsafe(48),
        "master_key": secrets.token_urlsafe(48),
    }
    dev_keys_file.write_text(json.dumps(generated, indent=2), encoding="utf-8")
    try:
        os.chmod(dev_keys_file, 0o600)
    except OSError:
        pass

    _cached_dev_secrets = generated
    return _cached_dev_secrets


def get_jwt_secret() -> str:
    """Return configured JWT signing secret or persistent local dev secret."""
    configured = os.getenv("JWT_SECRET", "").strip()
    if configured and configured != _JWT_PLACEHOLDER:
        return configured
    return _get_or_create_dev_secrets()["jwt_secret"]


def _get_master_fernet() -> Fernet:
    """Derive a Fernet AEAD cipher for encrypting per-creator private keys at rest."""
    configured = os.getenv("PROVENANCE_MASTER_KEY", "").strip()
    raw_secret = (
        configured
        if configured and configured != _MASTER_PLACEHOLDER
        else _get_or_create_dev_secrets()["master_key"]
    )
    key_material = hashlib.sha256(raw_secret.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(key_material))


def _load_private_key_from_config(raw_value: str) -> Ed25519PrivateKey:
    """Parse an Ed25519 private key from a PEM file path, inline PEM, 64-char hex, or passphrase."""
    candidate_path = Path(raw_value)
    if candidate_path.is_file():
        pem_bytes = candidate_path.read_bytes()
        loaded = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Configured PEM file does not contain an Ed25519 private key.")
        return loaded

    if raw_value.startswith("-----BEGIN"):
        loaded = serialization.load_pem_private_key(raw_value.encode("utf-8"), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Configured inline PEM does not contain an Ed25519 private key.")
        return loaded

    if len(raw_value) == 64:
        try:
            return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw_value))
        except ValueError:
            pass

    seed = hashlib.sha256(raw_value.encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def get_signing_key() -> Ed25519PrivateKey:
    """Return the ProvenanceOS server notary Ed25519 private key."""
    global _cached_notary_key
    if _cached_notary_key is not None:
        return _cached_notary_key

    configured = os.getenv("PROVENANCE_SIGNING_KEY", "").strip()
    if configured and configured != _SIGNING_PLACEHOLDER:
        _cached_notary_key = _load_private_key_from_config(configured)
    else:
        dev_hex = _get_or_create_dev_secrets()["notary_private_hex"]
        _cached_notary_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(dev_hex))

    return _cached_notary_key


def generate_creator_keypair() -> dict[str, str]:
    """Generate a fresh Ed25519 keypair for a creator and encrypt its private key at rest."""
    private_key = Ed25519PrivateKey.generate()
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    encrypted_private = _get_master_fernet().encrypt(raw_private).decode("utf-8")

    public_key = private_key.public_key()
    raw_public = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_key_hex = raw_public.hex()
    key_fingerprint = hashlib.sha256(raw_public).hexdigest()

    return {
        "encrypted_private_key": encrypted_private,
        "public_key_hex": public_key_hex,
        "public_key_pem": pem_public.decode("utf-8").strip(),
        "key_fingerprint": key_fingerprint,
    }


def decrypt_creator_private_key(encrypted_private_key: str) -> Ed25519PrivateKey:
    """Decrypt a stored creator Ed25519 private key using the master Fernet key."""
    try:
        raw_private = _get_master_fernet().decrypt(encrypted_private_key.encode("utf-8"))
    except InvalidToken as exc:
        raise ValueError("Unable to decrypt creator signing key with configured master key.") from exc
    return Ed25519PrivateKey.from_private_bytes(raw_private)


def sign_block_with_dual_keys(
    index: int,
    timestamp: str,
    artifact_hash: str,
    previous_hash: str,
    authoring_mode: str,
    creator_id: str,
    creator_name: str,
    creator_public_key: str,
    creator_private_key: Ed25519PrivateKey,
    notary_private_key: Optional[Ed25519PrivateKey] = None,
) -> tuple[str, str, str]:
    """Compute the block hash and return (block_hash, creator_signature, notary_signature)."""
    block_hash = generate_block_hash(
        index=index,
        timestamp=timestamp,
        artifact_hash=artifact_hash,
        previous_hash=previous_hash,
        authoring_mode=authoring_mode,
        creator_id=creator_id,
        creator_name=creator_name,
        creator_public_key=creator_public_key,
    )
    creator_sig = creator_private_key.sign(block_hash.encode("utf-8")).hex()
    notary_key = notary_private_key or get_signing_key()
    notary_payload = f"{block_hash}:{creator_sig}".encode("utf-8")
    notary_sig = notary_key.sign(notary_payload).hex()
    return block_hash, creator_sig, notary_sig


def verify_dual_signatures(
    index: int,
    timestamp: str,
    artifact_hash: str,
    previous_hash: str,
    authoring_mode: str,
    creator_id: str,
    creator_name: str,
    creator_public_key_hex: str,
    creator_signature: str,
    signature_or_digest: str,
    notary_public_key: Optional[Ed25519PublicKey] = None,
) -> tuple[bool, bool, str]:
    """Recompute block hash and independently verify both creator and notary Ed25519 signatures."""
    expected_block_hash = generate_block_hash(
        index=index,
        timestamp=timestamp,
        artifact_hash=artifact_hash,
        previous_hash=previous_hash,
        authoring_mode=authoring_mode,
        creator_id=creator_id,
        creator_name=creator_name,
        creator_public_key=creator_public_key_hex,
    )

    creator_valid = False
    try:
        creator_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(creator_public_key_hex))
        creator_pub.verify(bytes.fromhex(creator_signature), expected_block_hash.encode("utf-8"))
        creator_valid = True
    except (ValueError, InvalidSignature):
        creator_valid = False

    notary_valid = False
    notary_key = notary_public_key or get_signing_key().public_key()
    try:
        notary_payload = f"{expected_block_hash}:{creator_signature}".encode("utf-8")
        notary_key.verify(bytes.fromhex(signature_or_digest), notary_payload)
        notary_valid = True
    except (ValueError, InvalidSignature):
        notary_valid = False

    return creator_valid, notary_valid, expected_block_hash


def verify_ed25519_hex_signature(
    public_key_hex: str, signature_hex: str, payload: str | bytes
) -> bool:
    """Verify a hex-encoded Ed25519 signature over UTF-8 text or raw bytes."""
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    try:
        pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex.strip()))
        pub_key.verify(bytes.fromhex(signature_hex.strip()), data)
        return True
    except (ValueError, InvalidSignature):
        return False


def compute_public_key_fingerprint(public_key_hex: str) -> str:
    """Return the SHA-256 fingerprint of a raw hex-encoded Ed25519 public key."""
    try:
        return hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()
    except ValueError:
        return compute_sha256(public_key_hex)


def compute_attestation_digest(
    block_index: int,
    artifact_hash: str,
    attestation_role: str,
    note: Optional[str],
    timestamp: str,
) -> str:
    """Compute a deterministic SHA-256 digest for a multi-party co-attestation payload."""
    canonical = canonicalize_payload(
        {
            "block_index": block_index,
            "artifact_hash": artifact_hash,
            "attestation_role": attestation_role,
            "note": note or "",
            "timestamp": timestamp,
        }
    )
    return compute_sha256(canonical)


def sign_attestation_payload(
    block_index: int,
    artifact_hash: str,
    attestation_role: str,
    note: Optional[str],
    timestamp: str,
    attester_private_key: Ed25519PrivateKey,
) -> str:
    """Sign a canonical co-attestation digest using the attester's Ed25519 private key."""
    digest = compute_attestation_digest(
        block_index=block_index,
        artifact_hash=artifact_hash,
        attestation_role=attestation_role,
        note=note,
        timestamp=timestamp,
    )
    return attester_private_key.sign(digest.encode("utf-8")).hex()


def verify_attestation_signature(
    block_index: int,
    artifact_hash: str,
    attestation_role: str,
    note: Optional[str],
    timestamp: str,
    attester_public_key_hex: str,
    signature_hex: str,
) -> bool:
    """Verify a co-attestation Ed25519 signature against the recomputed canonical digest."""
    digest = compute_attestation_digest(
        block_index=block_index,
        artifact_hash=artifact_hash,
        attestation_role=attestation_role,
        note=note,
        timestamp=timestamp,
    )
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(attester_public_key_hex))
        pub.verify(bytes.fromhex(signature_hex), digest.encode("utf-8"))
        return True
    except (ValueError, InvalidSignature):
        return False


def is_valid_sha256_hex(digest: str) -> bool:
    """Return True if digest is a 64-character hexadecimal SHA-256 string."""
    if len(digest) != 64:
        return False
    try:
        bytes.fromhex(digest)
        return True
    except ValueError:
        return False


def get_signing_metadata(private_key: Optional[Ed25519PrivateKey] = None) -> dict[str, str]:
    """Export server notary public key and algorithm metadata for third-party verification."""
    key = private_key or get_signing_key()
    public_key = key.public_key()
    raw_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    configured = os.getenv("PROVENANCE_SIGNING_KEY", "").strip()
    key_source = "env" if configured and configured != _SIGNING_PLACEHOLDER else "local_dev_key"
    return {
        "algorithm": "Ed25519",
        "hash_algorithm": "SHA-256",
        "public_key_hex": raw_bytes.hex(),
        "public_key_pem": pem_bytes.decode("utf-8").strip(),
        "key_source": key_source,
    }
