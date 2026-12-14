#!/usr/bin/env python3
"""End-to-end security, provenance ledger, forensics, and offline verification tests."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = BACKEND_DIR.parent
CLI_PATH = REPO_DIR / "sdk" / "provenance_cli.py"
OFFLINE_CLI_PATH = REPO_DIR / "sdk" / "offline_verify.py"


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("provenance_cli", CLI_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _LocalServerContext:
    """Starts an isolated FastAPI uvicorn server backed by a temp SQLite database."""

    def __init__(
        self,
        extra_env: Optional[dict[str, str]] = None,
        omit_database_url: bool = False,
    ) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmpdir.name)
        self.db_path = self.tmp_path / "test_provenance.db"
        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._extra_env = extra_env or {}
        self._omit_database_url = omit_database_url

    def __enter__(self) -> "_LocalServerContext":
        env = os.environ.copy()
        if not self._omit_database_url:
            env["DATABASE_URL"] = f"sqlite:///{self.db_path}"
        else:
            env.pop("DATABASE_URL", None)
        env.update(
            {
                "APP_ENV": "development",
                "DEV_MODE": "true",
                "CORS_ORIGINS": "http://localhost:5173",
                "TRUST_PROXY_HEADERS": "false",
                "RATE_LIMIT_AUTH_PER_MIN": "120",
                "RATE_LIMIT_ARTIFACTS_PER_MIN": "120",
                "RATE_LIMIT_VERIFY_PER_MIN": "120",
            }
        )
        env.update(self._extra_env)

        self._proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--no-proxy-headers",
                "--log-level",
                "warning",
            ],
            cwd=str(BACKEND_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        for _ in range(50):
            try:
                with urllib.request.urlopen(f"{self.base_url}/health", timeout=1) as resp:
                    if resp.status == 200:
                        return self
            except Exception:
                time.sleep(0.15)
        raise RuntimeError(f"uvicorn did not start cleanly at {self.base_url}")

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=3)
        self._tmpdir.cleanup()

    def request_json(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, Any]:
        req_headers = {"Content-Type": "application/json", **(headers or {})}
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            code = exc.code
            exc.close()
            return code, json.loads(raw) if raw.startswith("{") else raw

    def post_multipart(
        self,
        path: str,
        fields: dict[str, str],
        file_items: list[tuple[str, str, bytes, str]],
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, Any]:
        cli_mod = _load_cli_module()
        body, content_type = cli_mod._encode_multipart_items(fields=fields, file_items=file_items)
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={"Content-Type": content_type, **(headers or {})},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            code = exc.code
            exc.close()
            return code, json.loads(raw) if raw.startswith("{") else raw


class ProvenanceEndToEndTests(unittest.TestCase):
    """Comprehensive v0.1–v0.13 local security, ledger, and verifier suite."""

    def test_auth_api_keys_scopes_and_key_rotation(self) -> None:
        with _LocalServerContext() as srv:
            # Oversized password >72 bytes fails cleanly with 422 (no bcrypt 500)
            code, _ = srv.request_json(
                "POST",
                "/auth/register",
                {"name": "Long", "email": "long@example.com", "password": "A" * 80},
            )
            self.assertEqual(code, 422)

            code, reg = srv.request_json(
                "POST",
                "/auth/register",
                {"name": "Alice Creator", "email": "alice@example.com", "password": "StrongPassword!123"},
            )
            self.assertEqual(code, 201)
            token = reg["access_token"]
            jwt_h = {"Authorization": f"Bearer {token}"}

            code, login = srv.request_json(
                "POST",
                "/auth/login",
                {"email": "alice@example.com", "password": "StrongPassword!123"},
            )
            self.assertEqual(code, 200)
            self.assertIn("access_token", login)

            # Read-only API key vs write API key enforcement
            code, ro_key = srv.request_json(
                "POST",
                "/auth/api-keys",
                {"name": "RO", "scopes": ["artifacts:read"]},
                headers=jwt_h,
            )
            self.assertEqual(code, 201)

            code, rw_key = srv.request_json(
                "POST",
                "/auth/api-keys",
                {"name": "RW", "scopes": ["artifacts:write"]},
                headers=jwt_h,
            )
            self.assertEqual(code, 201)

            code, _ = srv.request_json(
                "POST",
                "/artifacts",
                {"title": "Blocked", "content": "RO cannot write", "authoring_mode": "human"},
                headers={"X-API-Key": ro_key["api_key"]},
            )
            self.assertEqual(code, 403)

            code, b0 = srv.request_json(
                "POST",
                "/artifacts",
                {"title": "Root", "content": "Signed with key v1", "authoring_mode": "human"},
                headers={"X-API-Key": rw_key["api_key"]},
            )
            self.assertEqual(code, 201)
            old_fp = reg["user"]["key_fingerprint"]

            # Rotate keypair and verify historical block still validates dual signatures
            code, rotated = srv.request_json("POST", "/auth/rotate-key", {}, headers=jwt_h)
            self.assertEqual(code, 200)
            self.assertEqual(rotated["previous_key_fingerprint"], old_fp)
            self.assertNotEqual(rotated["user"]["key_fingerprint"], old_fp)

            code, proof0 = srv.request_json("GET", f"/proof/{b0['index']}")
            self.assertEqual(code, 200)
            self.assertTrue(proof0["dual_signature_valid"])
            self.assertTrue(proof0["chain_valid"])

    def test_text_file_batch_lineage_and_co_attestation(self) -> None:
        with _LocalServerContext() as srv:
            _, reg_a = srv.request_json(
                "POST",
                "/auth/register",
                {"name": "Author One", "email": "author1@example.com", "password": "StrongPassword!123"},
            )
            _, reg_b = srv.request_json(
                "POST",
                "/auth/register",
                {"name": "Reviewer Two", "email": "reviewer2@example.com", "password": "StrongPassword!123"},
            )
            h_a = {"Authorization": f"Bearer {reg_a['access_token']}"}
            h_b = {"Authorization": f"Bearer {reg_b['access_token']}"}

            # Text parent + child linked revision
            code, parent = srv.request_json(
                "POST",
                "/artifacts",
                {"title": "Spec v1", "content": "Core spec text.", "authoring_mode": "human"},
                headers=h_a,
            )
            self.assertEqual(code, 201)

            code, child = srv.request_json(
                "POST",
                "/artifacts",
                {
                    "title": "Spec v2",
                    "content": "Core spec text.\nAI summary.",
                    "authoring_mode": "ai_assisted",
                    "parent_hash": parent["artifact_hash"],
                    "notes": "AI-assisted revision",
                },
                headers=h_a,
            )
            self.assertEqual(code, 201)
            self.assertEqual(child["parent_hash"], parent["artifact_hash"])

            # Binary upload with path-traversal sanitization
            sample_bytes = b"binary-provenance-payload-v0.13"
            code, file_block = srv.post_multipart(
                "/artifacts/upload",
                fields={"authoring_mode": "human", "title": "Uploaded Asset"},
                file_items=[("file", "..\\..\\nested\\asset.bin", sample_bytes, "application/octet-stream")],
                headers=h_a,
            )
            self.assertEqual(code, 201)
            self.assertEqual(file_block["file_name"], "asset.bin")

            # Batch upload
            code, batch_res = srv.post_multipart(
                "/artifacts/batch-upload",
                fields={"authoring_mode": "human", "title_prefix": "Batch"},
                file_items=[
                    ("files", "b1.txt", b"batch file one", "text/plain"),
                    ("files", "b2.txt", b"batch file two", "text/plain"),
                ],
                headers=h_a,
            )
            self.assertEqual(code, 201)
            self.assertEqual(batch_res["count"], 2)

            # Multi-party co-attestation on child block
            code, att = srv.request_json(
                "POST",
                f"/artifacts/{child['index']}/attest",
                {"attestation_role": "reviewer", "note": "Peer reviewed lineage"},
                headers=h_b,
            )
            self.assertEqual(code, 201)
            self.assertTrue(att["signature_valid"])

            # Verify authentic vs 1-byte modified file
            code, f_ok = srv.post_multipart(
                "/verify/file",
                fields={},
                file_items=[("file", "asset.bin", sample_bytes, "application/octet-stream")],
            )
            self.assertEqual(code, 200)
            self.assertTrue(f_ok["verified"])

            code, f_bad = srv.post_multipart(
                "/verify/file",
                fields={},
                file_items=[("file", "asset.bin", sample_bytes + b"!", "application/octet-stream")],
            )
            self.assertEqual(code, 200)
            self.assertFalse(f_bad["verified"])
            self.assertEqual(f_bad["status"], "UNVERIFIED / MODIFIED FILE")

    def test_selective_disclosure_verification(self) -> None:
        with _LocalServerContext() as srv:
            _, reg = srv.request_json(
                "POST",
                "/auth/register",
                {"name": "Discloser", "email": "disclose@example.com", "password": "StrongPassword!123"},
            )
            auth_h = {"Authorization": f"Bearer {reg['access_token']}"}

            full_text = "Public Header\nConfidential Salary: $200k\nPublic Footer"
            code, block = srv.request_json(
                "POST",
                "/artifacts",
                {
                    "title": "Selective Memo",
                    "content": full_text,
                    "authoring_mode": "human",
                    "disclosed_segments": ["Public Header", "Public Footer"],
                    "redacted_sections": ["Confidential Salary: $200k"],
                    "redaction_note": "Compensation hidden",
                },
                headers=auth_h,
            )
            self.assertEqual(code, 201)

            code, res_partial = srv.request_json(
                "POST",
                "/verify/redacted",
                {
                    "block_index": block["index"],
                    "original_or_disclosed_text": "Public Header",
                    "disclosed_only": True,
                },
            )
            self.assertEqual(code, 200)
            self.assertTrue(res_partial["verified"])
            self.assertEqual(res_partial["status"], "PARTIAL_DISCLOSURE_VERIFIED")

            code, res_bad = srv.request_json(
                "POST",
                "/verify/redacted",
                {
                    "block_index": block["index"],
                    "original_or_disclosed_text": "Forged Snippet",
                    "disclosed_only": True,
                },
            )
            self.assertEqual(code, 200)
            self.assertFalse(res_bad["verified"])
            self.assertEqual(res_bad["status"], "MISMATCH_OR_TAMPERED")

    def test_tamper_forensics_xray_and_production_lockdown(self) -> None:
        with _LocalServerContext() as srv:
            _, reg = srv.request_json(
                "POST",
                "/auth/register",
                {"name": "Forensics Op", "email": "forensics@example.com", "password": "StrongPassword!123"},
            )
            auth_h = {"Authorization": f"Bearer {reg['access_token']}"}

            code, seeded = srv.request_json("POST", "/dev/reset", {"seed_demo": True}, headers=auth_h)
            self.assertEqual(code, 200)
            self.assertEqual(seeded["chain_length"], 3)

            code, _ = srv.request_json(
                "POST",
                "/dev/tamper",
                {"index": 0, "field": "creator_name", "new_value": "Tampered Author"},
                headers=auth_h,
            )
            self.assertEqual(code, 200)

            code, ver = srv.request_json("GET", "/verify")
            self.assertEqual(code, 200)
            self.assertFalse(ver["is_valid"])
            self.assertTrue(ver["tampering_detected"])
            self.assertEqual(ver["forensics"]["broken_indices"], [0])
            self.assertEqual(ver["forensics"]["downstream_impacted_indices"], [1, 2])

        # Production env permanently locks /dev/* to HTTP 403 while /health and /verify remain 200
        with _LocalServerContext(extra_env={"APP_ENV": "production", "DEV_MODE": "false"}) as prod_srv:
            c_h, _ = prod_srv.request_json("GET", "/health")
            c_v, _ = prod_srv.request_json("GET", "/verify")
            c_r, _ = prod_srv.request_json("POST", "/dev/reset", {"seed_demo": False})
            c_t, _ = prod_srv.request_json(
                "POST", "/dev/tamper", {"index": 0, "field": "creator_name", "new_value": "X"}
            )
            self.assertEqual(c_h, 200)
            self.assertEqual(c_v, 200)
            self.assertEqual(c_r, 403)
            self.assertEqual(c_t, 403)

    def test_receipt_bundle_and_offline_airgapped_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as artifact_dir:
            art = Path(artifact_dir)
            with _LocalServerContext() as srv:
                _, reg = srv.request_json(
                    "POST",
                    "/auth/register",
                    {"name": "Bundle Auditor", "email": "bundle@example.com", "password": "StrongPassword!123"},
                )
                auth_h = {"Authorization": f"Bearer {reg['access_token']}"}
                srv.request_json("POST", "/dev/reset", {"seed_demo": True}, headers=auth_h)

                code, proof1 = srv.request_json("GET", "/proof/1")
                self.assertEqual(code, 200)
                code, rv = srv.request_json("POST", "/verify/receipt", proof1)
                self.assertEqual(code, 200)
                self.assertTrue(rv["verified"])

                code, bundle = srv.request_json("GET", "/audit/bundle")
                self.assertEqual(code, 200)
                code, bv = srv.request_json("POST", "/verify/bundle", bundle)
                self.assertEqual(code, 200)
                self.assertTrue(bv["verified"])

                receipt_ok = art / "receipt_ok.json"
                bundle_ok = art / "bundle_ok.json"
                receipt_ok.write_text(json.dumps(proof1), encoding="utf-8")
                bundle_ok.write_text(json.dumps(bundle), encoding="utf-8")

                receipt_bad = art / "receipt_bad.json"
                mutated_receipt = copy.deepcopy(proof1)
                mutated_receipt["block"]["creator_name"] = "Forged"
                receipt_bad.write_text(json.dumps(mutated_receipt), encoding="utf-8")

                bundle_bad = art / "bundle_bad.json"
                mutated_bundle = copy.deepcopy(bundle)
                mutated_bundle["blocks"][0]["title"] = "Tampered"
                bundle_bad.write_text(json.dumps(mutated_bundle), encoding="utf-8")

            # Server is now completely shut down; verify air-gapped CLI exits 0 on valid & 1 on tampered
            r_ok = subprocess.run(
                [sys.executable, str(OFFLINE_CLI_PATH), str(receipt_ok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

            b_ok = subprocess.run(
                [sys.executable, str(OFFLINE_CLI_PATH), str(bundle_ok), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(b_ok.returncode, 0, b_ok.stdout + b_ok.stderr)
            self.assertTrue(json.loads(b_ok.stdout)["verified"])

            r_bad = subprocess.run(
                [sys.executable, str(OFFLINE_CLI_PATH), str(receipt_bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_bad.returncode, 1, r_bad.stdout + r_bad.stderr)

            b_bad = subprocess.run(
                [sys.executable, str(OFFLINE_CLI_PATH), str(bundle_bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(b_bad.returncode, 1, b_bad.stdout + b_bad.stderr)

    def test_provenance_data_dir_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as data_tmp:
            data_dir = Path(data_tmp) / "persisted_volume"
            with _LocalServerContext(
                extra_env={"PROVENANCE_DATA_DIR": str(data_dir)},
                omit_database_url=True,
            ) as srv:
                code, reg = srv.request_json(
                    "POST",
                    "/auth/register",
                    {"name": "Volume User", "email": "vol@example.com", "password": "StrongPassword!123"},
                )
                self.assertEqual(code, 201)
                self.assertTrue((data_dir / "provenance.db").is_file())
                self.assertTrue((data_dir / ".provenance_dev_keys.json").is_file())
                self.assertIn("access_token", reg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
