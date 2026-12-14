"""SQLAlchemy database engine, ORM models, and lightweight SQLite migrations."""

import os
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

DEFAULT_DATABASE_URL = "sqlite:///./provenance.db"


class Base(DeclarativeBase):
    """Declarative base for ProvenanceOS SQLite tables."""


class UserRecord(Base):
    """Authenticated creator account persisted in SQLite."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)

    creator_keys: Mapped[list["CreatorKeyRecord"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        order_by="CreatorKeyRecord.id.desc()",
    )
    api_keys: Mapped[list["ApiKeyRecord"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )

    @property
    def creator_key(self) -> "CreatorKeyRecord | None":
        """Return the active Ed25519 key record (or newest record if none active)."""
        for key in self.creator_keys:
            if key.status == "active":
                return key
        return self.creator_keys[0] if self.creator_keys else None


class CreatorKeyRecord(Base):
    """Per-creator Ed25519 keypair with rotation/revocation lifecycle and encrypted secret."""

    __tablename__ = "creator_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    encrypted_private_key: Mapped[str] = mapped_column(Text, nullable=False)
    public_key_hex: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    rotated_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    revoked_at: Mapped[str | None] = mapped_column(String(64), nullable=True)

    user: Mapped[UserRecord] = relationship(back_populates="creator_keys")


class ApiKeyRecord(Base):
    """Scoped developer API keys stored exclusively as SHA-256 hashes."""

    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    scopes: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    last_used_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    user: Mapped[UserRecord] = relationship(back_populates="api_keys")


class LedgerBlockRecord(Base):
    """Persistent hash-chain ledger block with dual signatures and artifact metadata."""

    __tablename__ = "ledger_blocks"

    index: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    authoring_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    creator_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    creator_name: Mapped[str] = mapped_column(String(120), nullable=False)
    creator_public_key: Mapped[str] = mapped_column(String(64), nullable=False)
    creator_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    signature_or_digest: Mapped[str] = mapped_column(String(128), nullable=False)

    # v0.3+ artifact & file metadata (lightweight; raw binary blobs are never persisted)
    artifact_type: Mapped[str] = mapped_column(String(16), default="text", nullable=False)
    title: Mapped[str | None] = mapped_column(String(200), nullable=True)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    file_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mime_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    parent_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # v0.4 selective disclosure metadata (JSON-encoded string lists)
    disclosed_segments: Mapped[str | None] = mapped_column(Text, nullable=True)
    redacted_sections: Mapped[str | None] = mapped_column(Text, nullable=True)
    segment_hashes: Mapped[str | None] = mapped_column(Text, nullable=True)
    redaction_note: Mapped[str | None] = mapped_column(Text, nullable=True)


class AuditLogRecord(Base):
    """Append-only security and ledger event audit log persisted in SQLite."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")


class BlockAttestationRecord(Base):
    """Multi-party Ed25519 co-attestation counter-signature on a ledger block."""

    __tablename__ = "block_attestations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    block_index: Mapped[int] = mapped_column(
        Integer, ForeignKey("ledger_blocks.index", ondelete="CASCADE"), index=True, nullable=False
    )
    attester_user_id: Mapped[str] = mapped_column(String(36), index=True, nullable=False)
    attester_name: Mapped[str] = mapped_column(String(120), nullable=False)
    attester_email: Mapped[str] = mapped_column(String(255), nullable=False)
    attester_public_key: Mapped[str] = mapped_column(String(64), nullable=False)
    attestation_role: Mapped[str] = mapped_column(String(32), nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    signature_hex: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)


_LEDGER_BLOCK_MIGRATIONS: dict[str, str] = {
    "artifact_type": "VARCHAR(16) NOT NULL DEFAULT 'text'",
    "title": "VARCHAR(200)",
    "content": "TEXT",
    "file_name": "VARCHAR(255)",
    "file_size": "INTEGER",
    "mime_type": "VARCHAR(120)",
    "notes": "TEXT",
    "parent_hash": "VARCHAR(128)",
    "disclosed_segments": "TEXT",
    "redacted_sections": "TEXT",
    "segment_hashes": "TEXT",
    "redaction_note": "TEXT",
}

_CREATOR_KEY_MIGRATIONS: dict[str, str] = {
    "status": "VARCHAR(16) NOT NULL DEFAULT 'active'",
    "rotated_at": "VARCHAR(64)",
    "revoked_at": "VARCHAR(64)",
}


def _resolve_database_url() -> str:
    explicit_url = os.getenv("DATABASE_URL", "").strip()
    if explicit_url:
        return explicit_url
    data_dir = os.getenv("PROVENANCE_DATA_DIR", "").strip()
    if data_dir:
        resolved_dir = Path(data_dir).expanduser().resolve()
        resolved_dir.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{(resolved_dir / 'provenance.db').as_posix()}"
    return DEFAULT_DATABASE_URL


def _build_engine(database_url: str):
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    if database_url.startswith("sqlite:///"):
        db_file = Path(database_url.removeprefix("sqlite:///"))
        if db_file.parent and str(db_file.parent) not in (".", ""):
            db_file.parent.mkdir(parents=True, exist_ok=True)
    return create_engine(database_url, connect_args=connect_args, future=True)


DATABASE_URL = _resolve_database_url()
engine = _build_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _migrate_sqlite_columns() -> None:
    """Safely migrate pre-existing SQLite provenance.db tables to v0.5 schema."""
    if not str(engine.url).startswith("sqlite"):
        return
    with engine.begin() as conn:
        ledger_rows = conn.execute(text("PRAGMA table_info(ledger_blocks)")).fetchall()
        existing_ledger_cols = {row[1] for row in ledger_rows}
        for column_name, column_ddl in _LEDGER_BLOCK_MIGRATIONS.items():
            if column_name not in existing_ledger_cols:
                conn.execute(
                    text(f"ALTER TABLE ledger_blocks ADD COLUMN {column_name} {column_ddl}")
                )

        key_rows = conn.execute(text("PRAGMA table_info(creator_keys)")).fetchall()
        existing_key_cols = {row[1] for row in key_rows}
        for column_name, column_ddl in _CREATOR_KEY_MIGRATIONS.items():
            if column_name not in existing_key_cols:
                conn.execute(
                    text(f"ALTER TABLE creator_keys ADD COLUMN {column_name} {column_ddl}")
                )

        # Remove legacy UNIQUE constraint on creator_keys.user_id to allow key rotation history.
        table_sql_row = conn.execute(
            text("SELECT sql FROM sqlite_master WHERE type='table' AND name='creator_keys'")
        ).fetchone()
        table_sql = (table_sql_row[0] or "").upper() if table_sql_row else ""
        if "UNIQUE" in table_sql:
            conn.execute(
                text(
                    """
                    CREATE TABLE creator_keys_v05 (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        encrypted_private_key TEXT NOT NULL,
                        public_key_hex VARCHAR(64) NOT NULL,
                        public_key_pem TEXT NOT NULL,
                        key_fingerprint VARCHAR(64) NOT NULL,
                        status VARCHAR(16) NOT NULL DEFAULT 'active',
                        created_at VARCHAR(64) NOT NULL,
                        rotated_at VARCHAR(64),
                        revoked_at VARCHAR(64)
                    )
                    """
                )
            )
            conn.execute(
                text(
                    """
                    INSERT INTO creator_keys_v05 (
                        id, user_id, encrypted_private_key, public_key_hex,
                        public_key_pem, key_fingerprint, status, created_at, rotated_at, revoked_at
                    )
                    SELECT
                        id, user_id, encrypted_private_key, public_key_hex,
                        public_key_pem, key_fingerprint, status, created_at, rotated_at, revoked_at
                    FROM creator_keys
                    """
                )
            )
            conn.execute(text("DROP TABLE creator_keys"))
            conn.execute(text("ALTER TABLE creator_keys_v05 RENAME TO creator_keys"))
            conn.execute(
                text("CREATE INDEX ix_creator_keys_user_id ON creator_keys (user_id)")
            )


def init_db() -> None:
    """Create SQLite tables and run lightweight column/constraint migrations."""
    Base.metadata.create_all(bind=engine)
    _migrate_sqlite_columns()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
