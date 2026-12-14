#!/usr/bin/env python3
"""ProvenanceOS v0.8 Python SDK & CLI (zero third-party dependencies)."""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import re
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Optional

DEFAULT_API_URL = os.getenv("PROVENANCE_API_URL", "http://127.0.0.1:8000").rstrip("/")


def compute_file_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> tuple[str, int]:
    """Stream-compute SHA-256 hex digest and byte length for a local file."""
    digest = hashlib.sha256()
    total_bytes = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
            total_bytes += len(chunk)
    return digest.hexdigest(), total_bytes


def _encode_multipart_items(
    fields: dict[str, str],
    file_items: list[tuple[str, str, bytes, str]],
) -> tuple[bytes, str]:
    """Encode single- or multi-file multipart/form-data payload using stdlib only."""
    boundary = f"----ProvenanceOSBoundary{uuid.uuid4().hex}"
    parts: list[bytes] = []

    for name, value in fields.items():
        safe_field = re.sub(r'[\r\n\x00"]', "_", name)
        parts.append(f"--{boundary}\r\n".encode("utf-8"))
        parts.append(f'Content-Disposition: form-data; name="{safe_field}"\r\n\r\n'.encode("utf-8"))
        parts.append(value.encode("utf-8"))
        parts.append(b"\r\n")

    for file_field, file_name, file_bytes, mime_type in file_items:
        safe_field = re.sub(r'[\r\n\x00"]', "_", file_field)
        safe_filename = re.sub(r'[\r\n\x00"]', "_", Path(file_name).name) or "artifact.bin"
        safe_mime = re.sub(r"[\r\n\x00]", "", mime_type) or "application/octet-stream"
        parts.append(f"--{boundary}\r\n".encode("utf-8"))
        parts.append(
            f'Content-Disposition: form-data; name="{safe_field}"; filename="{safe_filename}"\r\n'.encode(
                "utf-8"
            )
        )
        parts.append(f"Content-Type: {safe_mime}\r\n\r\n".encode("utf-8"))
        parts.append(file_bytes)
        parts.append(b"\r\n")

    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class ProvenanceClient:
    """Lightweight Python SDK for signing, batch-signing, and verifying files."""

    def __init__(self, base_url: str = DEFAULT_API_URL, api_key: Optional[str] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.getenv("PROVENANCE_API_KEY")

    def _post_multipart(
        self,
        path: str,
        fields: dict[str, str],
        file_items: list[tuple[str, Path]],
        require_auth: bool = False,
    ) -> dict[str, Any]:
        encoded_files: list[tuple[str, str, bytes, str]] = []
        for field_name, file_path in file_items:
            mime_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
            encoded_files.append((field_name, file_path.name, file_path.read_bytes(), mime_type))

        body, content_type = _encode_multipart_items(fields=fields, file_items=encoded_files)
        headers: dict[str, str] = {"Content-Type": content_type}
        if require_auth:
            if not self.api_key:
                raise ValueError(
                    "API key required. Pass --api-key <pos_live_...> or set PROVENANCE_API_KEY."
                )
            headers["X-API-Key"] = self.api_key

        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers=headers,
            method="POST",
        )
        return self._send_request(request)

    def _post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return self._send_request(request)

    def _send_request(self, request: urllib.request.Request) -> dict[str, Any]:
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                detail = json.loads(raw).get("detail", raw)
            except json.JSONDecodeError:
                detail = raw
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Failed to connect to {self.base_url}: {exc.reason}") from exc

    @staticmethod
    def _load_json_dict(json_path: Path | str) -> dict[str, Any]:
        path = Path(json_path)
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"Expected JSON object in {path}, got {type(parsed).__name__}.")
        return parsed

    def sign_file(
        self,
        file_path: Path | str,
        mode: str = "human",
        title: Optional[str] = None,
        parent_hash: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> dict[str, Any]:
        """Upload and dual-sign a single binary or text file onto the ProvenanceOS ledger."""
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")

        fields: dict[str, str] = {"authoring_mode": mode}
        if title:
            fields["title"] = title
        if parent_hash:
            fields["parent_hash"] = parent_hash
        if notes:
            fields["notes"] = notes

        return self._post_multipart(
            "/artifacts/upload",
            fields=fields,
            file_items=[("file", path)],
            require_auth=True,
        )

    def batch_sign_files(
        self,
        file_paths: list[Path | str],
        mode: str = "human",
        title_prefix: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> dict[str, Any]:
        """Upload and sequentially dual-sign multiple files via /artifacts/batch-upload."""
        if not file_paths:
            raise ValueError("At least one file path is required for batch-sign.")

        resolved_paths: list[tuple[str, Path]] = []
        for raw_path in file_paths:
            path = Path(raw_path)
            if not path.is_file():
                raise FileNotFoundError(f"File not found: {path}")
            resolved_paths.append(("files", path))

        fields: dict[str, str] = {"authoring_mode": mode}
        if title_prefix:
            fields["title_prefix"] = title_prefix
        if notes:
            fields["notes"] = notes

        return self._post_multipart(
            "/artifacts/batch-upload",
            fields=fields,
            file_items=resolved_paths,
            require_auth=True,
        )

    def verify_file(
        self,
        file_path: Path | str,
        block_index: Optional[int] = None,
    ) -> dict[str, Any]:
        """Publicly verify a local file against the ProvenanceOS ledger."""
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")

        fields: dict[str, str] = {}
        if block_index is not None:
            fields["block_index"] = str(block_index)

        return self._post_multipart(
            "/verify/file",
            fields=fields,
            file_items=[("file", path)],
            require_auth=False,
        )

    def verify_receipt(self, receipt_path: Path | str) -> dict[str, Any]:
        """Publicly verify an exported provenance proof receipt JSON via POST /verify/receipt."""
        payload = self._load_json_dict(receipt_path)
        return self._post_json("/verify/receipt", payload)

    def verify_bundle(self, bundle_path: Path | str) -> dict[str, Any]:
        """Publicly verify an exported Chain Audit Bundle JSON via POST /verify/bundle."""
        payload = self._load_json_dict(bundle_path)
        return self._post_json("/verify/bundle", payload)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="provenance_cli.py",
        description="ProvenanceOS CLI — Cryptographically sign, batch-sign, and verify files.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    sign_cmd = subparsers.add_parser("sign", help="Sign a file onto the ProvenanceOS ledger.")
    sign_cmd.add_argument("file_path", help="Path to local file (PDF, image, code, media, etc.).")
    sign_cmd.add_argument(
        "--api-key",
        default=os.getenv("PROVENANCE_API_KEY"),
        help="Developer API key (pos_live_...) or set PROVENANCE_API_KEY.",
    )
    sign_cmd.add_argument(
        "--mode",
        choices=["human", "ai_assisted", "unverified"],
        default="human",
        help="Authoring mode classification (default: human).",
    )
    sign_cmd.add_argument("--title", default=None, help="Optional human-readable artifact title.")
    sign_cmd.add_argument("--parent-hash", default=None, help="Optional parent artifact/block hash.")
    sign_cmd.add_argument("--notes", default=None, help="Optional provenance or revision notes.")
    sign_cmd.add_argument("--url", default=DEFAULT_API_URL, help=f"Backend URL (default: {DEFAULT_API_URL}).")
    sign_cmd.add_argument("--json", action="store_true", help="Output raw JSON response.")

    batch_cmd = subparsers.add_parser(
        "batch-sign", help="Stream-hash and sequentially sign multiple files in one batch."
    )
    batch_cmd.add_argument("file_paths", nargs="+", help="Paths to one or more local files.")
    batch_cmd.add_argument(
        "--api-key",
        default=os.getenv("PROVENANCE_API_KEY"),
        help="Developer API key (pos_live_...) or set PROVENANCE_API_KEY.",
    )
    batch_cmd.add_argument(
        "--mode",
        choices=["human", "ai_assisted", "unverified"],
        default="human",
        help="Authoring mode classification for all files in batch (default: human).",
    )
    batch_cmd.add_argument("--title-prefix", default=None, help="Optional prefix for artifact titles.")
    batch_cmd.add_argument("--notes", default=None, help="Optional shared provenance notes.")
    batch_cmd.add_argument("--url", default=DEFAULT_API_URL, help=f"Backend URL (default: {DEFAULT_API_URL}).")
    batch_cmd.add_argument("--json", action="store_true", help="Output raw JSON response.")

    verify_cmd = subparsers.add_parser("verify", help="Verify a local file against the ledger.")
    verify_cmd.add_argument("file_path", help="Path to local file to check.")
    verify_cmd.add_argument("--block-index", type=int, default=None, help="Optional specific block index.")
    verify_cmd.add_argument("--url", default=DEFAULT_API_URL, help=f"Backend URL (default: {DEFAULT_API_URL}).")
    verify_cmd.add_argument("--json", action="store_true", help="Output raw JSON response.")

    receipt_cmd = subparsers.add_parser(
        "verify-receipt", help="Verify an exported proof receipt JSON against the ledger."
    )
    receipt_cmd.add_argument("receipt_path", help="Path to exported proof receipt .json file.")
    receipt_cmd.add_argument("--url", default=DEFAULT_API_URL, help=f"Backend URL (default: {DEFAULT_API_URL}).")
    receipt_cmd.add_argument("--json", action="store_true", help="Output raw JSON response.")

    bundle_cmd = subparsers.add_parser(
        "verify-bundle", help="Verify an exported signed Chain Audit Bundle JSON."
    )
    bundle_cmd.add_argument("bundle_path", help="Path to exported audit bundle .json file.")
    bundle_cmd.add_argument("--url", default=DEFAULT_API_URL, help=f"Backend URL (default: {DEFAULT_API_URL}).")
    bundle_cmd.add_argument("--json", action="store_true", help="Output raw JSON response.")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "sign":
            file_path = Path(args.file_path)
            local_hash, local_size = compute_file_sha256(file_path)
            client = ProvenanceClient(base_url=args.url, api_key=args.api_key)
            block = client.sign_file(
                file_path=file_path,
                mode=args.mode,
                title=args.title,
                parent_hash=args.parent_hash,
                notes=args.notes,
            )
            if args.json:
                print(json.dumps(block, indent=2))
            else:
                print(f"[SIGNED] Block #{block['index']} minted on ProvenanceOS")
                print(f"  Title:              {block.get('title') or block.get('file_name')}")
                print(f"  File:               {block.get('file_name')} ({local_size} bytes)")
                print(f"  SHA-256:            {local_hash}")
                print(f"  Creator:            {block['creator_name']} ({block['creator_id']})")
                print(f"  Authoring Mode:     {block['authoring_mode']}")
                print(f"  Creator Signature:  {block['creator_signature'][:32]}...")
                print(f"  Notary Signature:   {block['signature_or_digest'][:32]}...")
                print(f"  Certificate URL:    http://localhost:5173/p/{block['index']}")
            return 0

        if args.command == "batch-sign":
            client = ProvenanceClient(base_url=args.url, api_key=args.api_key)
            batch = client.batch_sign_files(
                file_paths=args.file_paths,
                mode=args.mode,
                title_prefix=args.title_prefix,
                notes=args.notes,
            )
            if args.json:
                print(json.dumps(batch, indent=2))
            else:
                print(
                    f"[BATCH SIGNED] {batch['batch_id']} — {batch['count']} blocks "
                    f"({batch['total_bytes']} bytes)"
                )
                for block in batch["blocks"]:
                    print(
                        f"  - Block #{block['index']}: {block.get('file_name')} "
                        f"({block.get('file_size')} bytes) sha256={block['artifact_hash'][:16]}..."
                    )
            return 0

        if args.command == "verify":
            file_path = Path(args.file_path)
            client = ProvenanceClient(base_url=args.url)
            result = client.verify_file(file_path=file_path, block_index=args.block_index)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"[{result['status']}] {result['message']}")
                print(f"  File:               {result.get('file_name')} ({result['file_size']} bytes)")
                print(f"  Computed SHA-256:   {result['computed_file_hash']}")
                if result.get("matched_block"):
                    mb = result["matched_block"]
                    print(f"  Matched Block:      #{mb['index']} ({mb['authoring_mode']})")
                    print(f"  Creator:            {result.get('creator_name')}")
                    print(f"  Dual Signature OK:  {result.get('dual_signature_valid')}")
                    print(f"  Lineage Depth:      {len(result.get('lineage', []))}")
            return 0 if result.get("verified") else 1

        if args.command == "verify-receipt":
            client = ProvenanceClient(base_url=args.url)
            result = client.verify_receipt(args.receipt_path)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"[{result['status']}] {result['message']}")
                print(f"  Block Index:        #{result['block_index']}")
                print(f"  Block Hash Valid:   {result['expected_block_hash_valid']}")
                print(f"  Creator Sig Valid:  {result['creator_signature_valid']}")
                print(f"  Notary Sig Valid:   {result['notary_signature_valid']}")
                print(f"  Live Ledger Match:  {result['matches_live_ledger']}")
                print(f"  Chain Valid:        {result['chain_valid']}")
                for msg in result.get("mismatches", []):
                    print(f"  Mismatch:           {msg}")
            return 0 if result.get("verified") else 1

        if args.command == "verify-bundle":
            client = ProvenanceClient(base_url=args.url)
            result = client.verify_bundle(args.bundle_path)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"[{result['status']}] {result['message']}")
                print(f"  Chain Length:       {result['chain_length']}")
                print(f"  Bundle SHA-256 OK:  {result['bundle_sha256_valid']}")
                print(f"  Notary Seal Valid:  {result['notary_signature_valid']}")
                print(f"  Server Key Match:   {result['notary_key_matches_server']}")
                print(f"  Block Count Match:  {result['block_count_matches']}")
                print(f"  Block Sigs Valid:   {result['blocks_signature_valid']}")
                print(f"  Chain Clean:        {result['bundle_chain_clean']}")
                for msg in result.get("mismatches", []):
                    print(f"  Mismatch:           {msg}")
            return 0 if result.get("verified") else 1
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
