#!/usr/bin/env python3
"""ProvenanceOS v0.12 Standalone Air-Gapped Verifier (zero server calls, stdlib + pure Ed25519)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 verifier (zero third-party dependencies)
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, -1, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_decompress(encoded: bytes) -> Optional[tuple[int, int, int, int]]:
    if len(encoded) != 32:
        return None
    y_int = int.from_bytes(encoded, "little")
    sign = (y_int >> 255) & 1
    y = y_int & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(
    point: tuple[int, int, int, int], scalar: int
) -> tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return acc


def _point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


_BY = (4 * pow(5, -1, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE_POINT = (_BX, _BY, 1, (_BX * _BY) % _P)


def verify_ed25519_hex(public_key_hex: str, signature_hex: str, message: str | bytes) -> bool:
    """Verify a raw hex-encoded Ed25519 signature offline using pure RFC 8032 arithmetic."""
    try:
        pub_bytes = bytes.fromhex(public_key_hex.strip())
        sig_bytes = bytes.fromhex(signature_hex.strip())
    except ValueError:
        return False

    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False

    r_bytes = sig_bytes[:32]
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _Q:
        return False

    a_point = _point_decompress(pub_bytes)
    r_point = _point_decompress(r_bytes)
    if a_point is None or r_point is None:
        return False

    msg_bytes = message.encode("utf-8") if isinstance(message, str) else message
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + msg_bytes).digest(), "little") % _Q

    lhs = _scalar_mult(_scalar_mult(_BASE_POINT, s), 8)
    rhs = _scalar_mult(_point_add(r_point, _scalar_mult(a_point, k)), 8)
    return _point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# ProvenanceOS Canonical Hash & Dual-Signature Checks
# ---------------------------------------------------------------------------


def canonicalize_payload(payload: dict[str, Any]) -> str:
    """Serialize dictionary into ProvenanceOS canonical deterministic JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_sha256(text: str) -> str:
    """Return lowercase 64-char SHA-256 hex digest for UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_valid_sha256_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdefABCDEF" for ch in value)


def compute_artifact_hash(
    title: str,
    content: str,
    creator_name: str,
    authoring_mode: str,
    parent_hash: Optional[str] = None,
) -> str:
    normalized_parent = parent_hash.strip() if parent_hash and parent_hash.strip() else None
    return compute_sha256(
        canonicalize_payload(
            {
                "title": title,
                "content": content,
                "creator_name": creator_name,
                "authoring_mode": authoring_mode,
                "parent_hash": normalized_parent,
            }
        )
    )


def compute_block_hash(block: dict[str, Any]) -> str:
    return compute_sha256(
        canonicalize_payload(
            {
                "index": block.get("index"),
                "timestamp": block.get("timestamp"),
                "artifact_hash": block.get("artifact_hash"),
                "previous_hash": block.get("previous_hash"),
                "authoring_mode": block.get("authoring_mode"),
                "creator_id": block.get("creator_id"),
                "creator_name": block.get("creator_name"),
                "creator_public_key": block.get("creator_public_key"),
            }
        )
    )


def resolve_notary_public_key_hex(meta: Any) -> str:
    if not isinstance(meta, dict):
        return ""
    raw = meta.get("public_key_hex") or meta.get("notary_public_key") or ""
    return str(raw).strip()


def verify_attestations_list(block: dict[str, Any]) -> tuple[bool, list[str]]:
    attestations = block.get("attestations") or []
    mismatches: list[str] = []
    if not isinstance(attestations, list):
        return False, ["block.attestations must be a list."]

    for idx, att in enumerate(attestations):
        if not isinstance(att, dict):
            mismatches.append(f"Block #{block.get('index')} attestation[{idx}] is malformed.")
            continue
        digest = compute_sha256(
            canonicalize_payload(
                {
                    "block_index": att.get("block_index", block.get("index")),
                    "artifact_hash": att.get("artifact_hash", block.get("artifact_hash")),
                    "attestation_role": att.get("attestation_role", ""),
                    "note": att.get("note") or "",
                    "timestamp": att.get("created_at", ""),
                }
            )
        )
        ok = verify_ed25519_hex(
            str(att.get("attester_public_key", "")),
            str(att.get("signature_hex", "")),
            digest,
        )
        if not ok:
            mismatches.append(
                f"Block #{block.get('index')} co-attestation #{att.get('id', idx)} signature invalid."
            )
    return len(mismatches) == 0, mismatches


def verify_block_cryptography(
    block: dict[str, Any], notary_public_key_hex: str
) -> dict[str, Any]:
    """Verify a single block's block_hash, dual Ed25519 signatures, artifact digest, and attestations."""
    recomputed_block_hash = compute_block_hash(block)
    creator_pub = str(block.get("creator_public_key", "")).strip()
    creator_sig = str(block.get("creator_signature", "")).strip()
    notary_sig = str(block.get("signature_or_digest", "")).strip()

    creator_sig_valid = verify_ed25519_hex(creator_pub, creator_sig, recomputed_block_hash)
    notary_sig_valid = verify_ed25519_hex(
        notary_public_key_hex,
        notary_sig,
        f"{recomputed_block_hash}:{creator_sig}",
    )

    artifact_hash = str(block.get("artifact_hash", "")).strip()
    artifact_digest_valid = is_valid_sha256_hex(artifact_hash)
    if (
        artifact_digest_valid
        and block.get("artifact_type", "text") == "text"
        and block.get("title") is not None
        and block.get("content") is not None
    ):
        recomputed_artifact_hash = compute_artifact_hash(
            title=str(block["title"]),
            content=str(block["content"]),
            creator_name=str(block.get("creator_name", "")),
            authoring_mode=str(block.get("authoring_mode", "")),
            parent_hash=block.get("parent_hash"),
        )
        artifact_digest_valid = hmac.compare_digest(
            recomputed_artifact_hash.lower(), artifact_hash.lower()
        )

    att_valid, att_mismatches = verify_attestations_list(block)
    return {
        "recomputed_block_hash": recomputed_block_hash,
        "creator_signature_valid": creator_sig_valid,
        "notary_signature_valid": notary_sig_valid,
        "artifact_digest_valid": artifact_digest_valid,
        "attestations_valid": att_valid,
        "attestation_mismatches": att_mismatches,
    }


def detect_document_type(data: dict[str, Any]) -> str:
    if "bundle_sha256" in data or "notary_bundle_signature" in data:
        return "bundle"
    if "block" in data and (
        "expected_block_hash" in data or "signing_metadata" in data or "receipt_version" in data
    ):
        return "receipt"
    raise ValueError(
        "Unrecognized JSON document: expected a ProvenanceOS proof receipt or signed audit bundle."
    )


def verify_receipt_offline(data: dict[str, Any]) -> dict[str, Any]:
    block = data.get("block")
    if not isinstance(block, dict):
        raise ValueError("Receipt JSON missing 'block' object.")

    mismatches: list[str] = []
    block_index = block.get("index")
    top_index = data.get("block_index")
    if top_index is not None and top_index != block_index:
        mismatches.append(f"Top-level block_index ({top_index}) != block.index ({block_index}).")

    notary_hex = resolve_notary_public_key_hex(data.get("signing_metadata"))
    if not notary_hex:
        mismatches.append("Missing signing_metadata.public_key_hex for offline notary verification.")

    top_creator_pub = data.get("creator_public_key")
    if (
        isinstance(top_creator_pub, str)
        and top_creator_pub.strip()
        and top_creator_pub.strip().lower() != str(block.get("creator_public_key", "")).strip().lower()
    ):
        mismatches.append("Top-level creator_public_key does not match block.creator_public_key.")

    checks = verify_block_cryptography(block, notary_hex)
    expected_block_hash = str(data.get("expected_block_hash", "")).strip().lower()
    block_hash_valid = hmac.compare_digest(
        checks["recomputed_block_hash"].lower(), expected_block_hash
    )
    if not block_hash_valid:
        mismatches.append("Recomputed block_hash does not match claimed expected_block_hash.")

    prev_hash = str(block.get("previous_hash", "")).strip()
    if block_index == 0:
        previous_link_valid = prev_hash == "GENESIS"
    else:
        previous_link_valid = bool(prev_hash) and prev_hash != "GENESIS"
        lineage = data.get("lineage")
        if isinstance(lineage, list):
            for candidate in lineage:
                if isinstance(candidate, dict) and candidate.get("index") == (block_index - 1):
                    previous_link_valid = prev_hash == str(candidate.get("signature_or_digest", ""))
                    break

    if not previous_link_valid:
        mismatches.append("Block previous_hash linkage check failed.")
    if not checks["artifact_digest_valid"]:
        mismatches.append("Artifact hash/payload digest verification failed.")
    if not checks["creator_signature_valid"]:
        mismatches.append("Creator Ed25519 signature failed offline verification.")
    if not checks["notary_signature_valid"]:
        mismatches.append("Notary Ed25519 signature failed offline verification.")
    mismatches.extend(checks["attestation_mismatches"])

    verified = (
        block_hash_valid
        and previous_link_valid
        and checks["artifact_digest_valid"]
        and checks["creator_signature_valid"]
        and checks["notary_signature_valid"]
        and checks["attestations_valid"]
        and len(mismatches) == 0
    )

    return {
        "mode": "offline_receipt",
        "status": "RECEIPT_VERIFIED" if verified else "MISMATCH_OR_TAMPERED",
        "verified": verified,
        "block_index": block_index,
        "checks": {
            "block_hash_valid": block_hash_valid,
            "previous_link_valid": previous_link_valid,
            "artifact_digest_valid": checks["artifact_digest_valid"],
            "creator_signature_valid": checks["creator_signature_valid"],
            "notary_signature_valid": checks["notary_signature_valid"],
            "attestations_valid": checks["attestations_valid"],
        },
        "recomputed_block_hash": checks["recomputed_block_hash"],
        "claimed_expected_block_hash": expected_block_hash,
        "mismatches": mismatches,
    }


def verify_bundle_offline(data: dict[str, Any]) -> dict[str, Any]:
    mismatches: list[str] = []
    blocks = data.get("blocks")
    if not isinstance(blocks, list):
        raise ValueError("Bundle JSON missing 'blocks' array.")

    notary_meta = data.get("notary_signing_metadata") or {}
    notary_hex = resolve_notary_public_key_hex(notary_meta)
    if not notary_hex:
        mismatches.append(
            "Missing notary_signing_metadata.public_key_hex (or notary_public_key)."
        )

    forensics = data.get("forensics")
    if not isinstance(forensics, dict):
        forensics = {"broken_indices": [], "downstream_impacted_indices": [], "findings": []}

    chain_length = data.get("chain_length")
    resolved_chain_length = chain_length if isinstance(chain_length, int) else len(blocks)
    tampering_val = data.get("tampering_detected")
    if not isinstance(tampering_val, bool):
        tampering_val = bool(
            forensics.get("broken_indices") or forensics.get("downstream_impacted_indices")
        )
    is_valid_val = data.get("is_valid")
    if not isinstance(is_valid_val, bool):
        is_valid_val = not tampering_val

    canonical_bundle = canonicalize_payload(
        {
            "bundle_version": str(data.get("bundle_version", "1.0")),
            "generated_at": str(data.get("generated_at") or ""),
            "chain_length": resolved_chain_length,
            "is_valid": is_valid_val,
            "tampering_detected": tampering_val,
            "forensics": forensics,
            "notary_signing_metadata": notary_meta,
            "creator_keys": data.get("creator_keys") or [],
            "blocks": blocks,
            "recent_audit_events": data.get("recent_audit_events") or [],
        }
    )
    computed_bundle_sha256 = compute_sha256(canonical_bundle)
    claimed_bundle_sha256 = str(data.get("bundle_sha256", "")).strip()
    bundle_sha256_valid = hmac.compare_digest(
        computed_bundle_sha256.lower(), claimed_bundle_sha256.lower()
    )
    if not bundle_sha256_valid:
        mismatches.append("Recomputed canonical bundle_sha256 does not match bundle_sha256.")

    bundle_sig = str(data.get("notary_bundle_signature", "")).strip()
    notary_bundle_signature_valid = verify_ed25519_hex(
        notary_hex, bundle_sig, claimed_bundle_sha256
    )
    if not notary_bundle_signature_valid:
        mismatches.append("notary_bundle_signature failed offline Ed25519 verification.")

    block_count_matches = (not isinstance(chain_length, int)) or (len(blocks) == chain_length)
    if not block_count_matches:
        mismatches.append(
            f"chain_length ({chain_length}) does not match blocks count ({len(blocks)})."
        )

    blocks_chain_valid = True
    for pos, block in enumerate(blocks):
        if not isinstance(block, dict):
            blocks_chain_valid = False
            mismatches.append(f"blocks[{pos}] is not a valid object.")
            continue

        if block.get("index") != pos:
            blocks_chain_valid = False
            mismatches.append(f"blocks[{pos}] has non-sequential index {block.get('index')}.")

        expected_prev = "GENESIS" if pos == 0 else str(blocks[pos - 1].get("signature_or_digest", ""))
        if str(block.get("previous_hash", "")) != expected_prev:
            blocks_chain_valid = False
            mismatches.append(f"Block #{block.get('index', pos)} previous_hash chain link broken.")

        checks = verify_block_cryptography(block, notary_hex)
        if not checks["creator_signature_valid"]:
            blocks_chain_valid = False
            mismatches.append(f"Block #{block.get('index', pos)} creator Ed25519 signature invalid.")
        if not checks["notary_signature_valid"]:
            blocks_chain_valid = False
            mismatches.append(f"Block #{block.get('index', pos)} notary Ed25519 signature invalid.")
        if not checks["artifact_digest_valid"]:
            blocks_chain_valid = False
            mismatches.append(f"Block #{block.get('index', pos)} artifact_hash digest mismatch.")
        if not checks["attestations_valid"]:
            blocks_chain_valid = False
            mismatches.extend(checks["attestation_mismatches"])

    verified = (
        bundle_sha256_valid
        and notary_bundle_signature_valid
        and block_count_matches
        and blocks_chain_valid
        and len(mismatches) == 0
    )

    return {
        "mode": "offline_bundle",
        "status": "BUNDLE_VERIFIED" if verified else "MISMATCH_OR_TAMPERED",
        "verified": verified,
        "chain_length": resolved_chain_length,
        "checks": {
            "bundle_sha256_valid": bundle_sha256_valid,
            "notary_bundle_signature_valid": notary_bundle_signature_valid,
            "block_count_matches": block_count_matches,
            "blocks_chain_and_signatures_valid": blocks_chain_valid,
        },
        "computed_bundle_sha256": computed_bundle_sha256,
        "claimed_bundle_sha256": claimed_bundle_sha256,
        "mismatches": mismatches,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="offline_verify.py",
        description="ProvenanceOS Offline Air-Gapped Ed25519 & Hash-Chain Verifier.",
    )
    parser.add_argument(
        "json_path",
        help="Path to exported proof receipt (.json) or signed audit bundle (.json).",
    )
    parser.add_argument("--json", action="store_true", help="Print structured JSON result.")
    args = parser.parse_args(argv)

    target = Path(args.json_path)
    if not target.is_file():
        print(f"[ERROR] File not found: {target}", file=sys.stderr)
        return 2

    try:
        parsed = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Input JSON root must be an object.")
        doc_type = detect_document_type(parsed)
        report = (
            verify_receipt_offline(parsed)
            if doc_type == "receipt"
            else verify_bundle_offline(parsed)
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"[{report['status']}] mode={report['mode']} verified={report['verified']}")
        for check_name, passed in report["checks"].items():
            print(f"  {check_name:<36} {'PASS' if passed else 'FAIL'}")
        for msg in report["mismatches"]:
            print(f"  Mismatch: {msg}")

    return 0 if report["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
