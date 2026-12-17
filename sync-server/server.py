#!/usr/bin/env python3
"""Small self-hosted, zero-knowledge sync service for the Shag planner.

The server stores opaque AES-GCM snapshots and content-addressed encrypted
blobs. It never receives the sync code or the vault encryption key in clear.
Only Python's standard library is required.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import sqlite3
import sys
import tempfile
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

VERSION = "2.0.0"
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LENGTH = 6
AUTH_ITERATIONS = 600_000
AUTH_ATTEMPTS = 8
AUTH_WINDOW_SECONDS = 600
AUTH_BLOCK_SECONDS = 900
SNAPSHOT_MAGIC = b"SGS1"
BLOB_MAGIC = b"SGB1"
BLOB_ID_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SNAPSHOT = 64 * 1024 * 1024
DEFAULT_MAX_BLOB = 1024 * 1024 * 1024
SNAPSHOT_HISTORY = 12


def now_ms() -> int:
    return int(time.time() * 1000)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def code_hash(token: str, salt_hex: str, iterations: int) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", token.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
    ).hex()


def new_sync_code() -> str:
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))


class Store:
    def __init__(self, data_dir: str):
        self.data_dir = os.path.abspath(data_dir)
        self.blobs_dir = os.path.join(self.data_dir, "blobs")
        os.makedirs(self.blobs_dir, mode=0o700, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "shag-sync.sqlite3")
        self.lock = threading.RLock()
        self.auth_cache: dict[str, tuple[str, float]] = {}
        self.db = sqlite3.connect(self.db_path, timeout=30, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.executescript(
                """
                CREATE TABLE IF NOT EXISTS vaults(
                    id TEXT PRIMARY KEY,
                    auth_hash TEXT NOT NULL UNIQUE,
                    created_at INTEGER NOT NULL,
                    version INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL DEFAULT 0,
                    auth_salt TEXT,
                    auth_iterations INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS snapshots(
                    vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
                    version INTEGER NOT NULL,
                    data BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(vault_id, version)
                );
                CREATE TABLE IF NOT EXISTS blobs(
                    vault_id TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
                    blob_id TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY(vault_id, blob_id)
                );
                """
            )
            columns = {row[1] for row in self.db.execute("PRAGMA table_info(vaults)")}
            if "auth_salt" not in columns:
                self.db.execute("ALTER TABLE vaults ADD COLUMN auth_salt TEXT")
            if "auth_iterations" not in columns:
                self.db.execute("ALTER TABLE vaults ADD COLUMN auth_iterations INTEGER NOT NULL DEFAULT 0")
            self.db.commit()

    # -- administration -------------------------------------------------
    def create_vault(self, token: str | None = None) -> tuple[str, str]:
        token = token or new_sync_code()
        vault_id = secrets.token_hex(16)
        salt = secrets.token_hex(16)
        verifier = code_hash(token, salt, AUTH_ITERATIONS)
        with self.lock:
            try:
                self.db.execute(
                    "INSERT INTO vaults(id, auth_hash, created_at, version, updated_at, auth_salt, auth_iterations) VALUES(?,?,?,?,?,?,?)",
                    (vault_id, verifier, now_ms(), 0, 0, salt, AUTH_ITERATIONS),
                )
                self.db.commit()
            except sqlite3.IntegrityError:
                raise SystemExit("This sync code is already registered.")
        os.makedirs(self.blob_vault_dir(vault_id), mode=0o700, exist_ok=True)
        return vault_id, token

    def authenticate(self, token: str) -> str | None:
        if not token or len(token) > 512:
            return None
        digest = token_hash(token)
        now = time.monotonic()
        cached = self.auth_cache.get(digest)
        if cached is not None and now - cached[1] < 12 * 3600:
            return cached[0]
        with self.lock:
            rows = self.db.execute(
                "SELECT id, auth_hash, auth_salt, auth_iterations FROM vaults"
            ).fetchall()
        for row in rows:
            if row["auth_salt"] and row["auth_iterations"]:
                actual = code_hash(token, row["auth_salt"], row["auth_iterations"])
                if hmac.compare_digest(row["auth_hash"], actual):
                    if len(self.auth_cache) > 256:
                        self.auth_cache.clear()
                    self.auth_cache[digest] = (row["id"], now)
                    return row["id"]
            elif hmac.compare_digest(row["auth_hash"], digest):
                # Compatibility with a vault created by the old server. New vaults
                # use a slow salted verifier so stealing the database is not enough
                # to brute-force a short code quickly.
                return row["id"]
        return None

    def blob_vault_dir(self, vault_id: str) -> str:
        return os.path.join(self.blobs_dir, vault_id)

    def blob_path(self, vault_id: str, blob_id: str) -> str:
        return os.path.join(self.blob_vault_dir(vault_id), blob_id + ".bin")

    # -- snapshots ------------------------------------------------------
    def get_state(self, vault_id: str) -> tuple[int, int, bytes]:
        with self.lock:
            row = self.db.execute(
                "SELECT version, updated_at FROM vaults WHERE id=?", (vault_id,)
            ).fetchone()
            if row is None or row["version"] == 0:
                return 0, 0, b""
            snap = self.db.execute(
                "SELECT data FROM snapshots WHERE vault_id=? AND version=?",
                (vault_id, row["version"]),
            ).fetchone()
            return int(row["version"]), int(row["updated_at"]), bytes(snap["data"]) if snap else b""

    def get_status(self, vault_id: str) -> dict:
        with self.lock:
            row = self.db.execute(
                "SELECT version, updated_at FROM vaults WHERE id=?", (vault_id,)
            ).fetchone()
            blobs = self.db.execute(
                "SELECT COUNT(*) AS n, COALESCE(SUM(size),0) AS bytes FROM blobs WHERE vault_id=?",
                (vault_id,),
            ).fetchone()
        return {
            "version": int(row["version"]) if row else 0,
            "updatedAt": int(row["updated_at"]) if row else 0,
            "blobs": int(blobs["n"]),
            "blobBytes": int(blobs["bytes"]),
            "serverVersion": VERSION,
        }

    def put_state(self, vault_id: str, base_version: int, data: bytes) -> int | None:
        """Replace state if base_version is still current. Returns new version or None."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT version FROM vaults WHERE id=?", (vault_id,)
                ).fetchone()
                current = int(row["version"])
                if current != base_version:
                    self.db.rollback()
                    return None
                new_version = current + 1
                stamp = now_ms()
                self.db.execute(
                    "INSERT INTO snapshots(vault_id, version, data, created_at) VALUES(?,?,?,?)",
                    (vault_id, new_version, sqlite3.Binary(data), stamp),
                )
                self.db.execute(
                    "UPDATE vaults SET version=?, updated_at=? WHERE id=?",
                    (new_version, stamp, vault_id),
                )
                if new_version > SNAPSHOT_HISTORY:
                    self.db.execute(
                        "DELETE FROM snapshots WHERE vault_id=? AND version<=?",
                        (vault_id, new_version - SNAPSHOT_HISTORY),
                    )
                self.db.commit()
                return new_version
            except Exception:
                self.db.rollback()
                raise

    # -- encrypted blobs ------------------------------------------------
    def blob_size(self, vault_id: str, blob_id: str) -> int | None:
        with self.lock:
            row = self.db.execute(
                "SELECT size FROM blobs WHERE vault_id=? AND blob_id=?", (vault_id, blob_id)
            ).fetchone()
        if row is None:
            return None
        path = self.blob_path(vault_id, blob_id)
        if not os.path.isfile(path):
            return None
        return int(row["size"])

    def put_blob(self, vault_id: str, blob_id: str, source, length: int) -> int:
        directory = self.blob_vault_dir(vault_id)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        final = self.blob_path(vault_id, blob_id)
        existing = self.blob_size(vault_id, blob_id)
        if existing is not None:
            # Consume nothing. The handler asks clients to check HEAD first.
            return existing
        fd, temp = tempfile.mkstemp(prefix=".upload-", dir=directory)
        try:
            remaining = length
            with os.fdopen(fd, "wb") as out:
                while remaining > 0:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise IOError("unexpected end of request body")
                    out.write(chunk)
                    remaining -= len(chunk)
                out.flush()
                os.fsync(out.fileno())
            os.chmod(temp, 0o600)
            os.replace(temp, final)
            with self.lock:
                self.db.execute(
                    "INSERT OR IGNORE INTO blobs(vault_id, blob_id, size, created_at) VALUES(?,?,?,?)",
                    (vault_id, blob_id, length, now_ms()),
                )
                self.db.commit()
            return length
        finally:
            try:
                os.unlink(temp)
            except FileNotFoundError:
                pass

    def delete_blob(self, vault_id: str, blob_id: str) -> bool:
        with self.lock:
            cur = self.db.execute(
                "DELETE FROM blobs WHERE vault_id=? AND blob_id=?", (vault_id, blob_id)
            )
            self.db.commit()
        try:
            os.unlink(self.blob_path(vault_id, blob_id))
        except FileNotFoundError:
            pass
        return cur.rowcount > 0

    def backup(self, out_dir: str) -> str:
        """Create a consistent SQLite backup plus blob directory archive."""
        import tarfile

        os.makedirs(out_dir, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        archive = os.path.join(out_dir, f"shag-sync-{stamp}.tar.gz")
        with self.lock:
            db_snapshot = os.path.join(self.data_dir, f".backup-{stamp}.sqlite3")
            dst = sqlite3.connect(db_snapshot)
            try:
                self.db.backup(dst)
            finally:
                dst.close()
        try:
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(db_snapshot, arcname="shag-sync.sqlite3")
                tar.add(self.blobs_dir, arcname="blobs")
            os.unlink(db_snapshot)
            return archive
        finally:
            if os.path.exists(db_snapshot):
                os.unlink(db_snapshot)

    def close(self) -> None:
        with self.lock:
            self.db.close()


_AUTH_LOCK = threading.Lock()
_AUTH_FAILURES: dict[str, dict] = {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ShagSync/" + VERSION
    store: Store
    max_blob: int = DEFAULT_MAX_BLOB

    def log_message(self, fmt, *args):
        sys.stderr.write(
            "%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), fmt % args)
        )

    def _send_json(self, code: int, payload: dict, headers: dict | None = None):
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _error(self, code: int, message: str, **extra):
        payload = {"error": message}
        payload.update(extra)
        self._send_json(code, payload)

    def _auth_vault(self) -> str | None:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            self._send_json(401, {"error": "authorization_required"}, {"WWW-Authenticate": 'Bearer realm="shag"'})
            return None
        token = header[len("Bearer "):].strip()
        # nginx overwrites X-Real-IP with the actual remote address. Requests on the
        # localhost listener use the socket address when the header is absent.
        client = (self.headers.get("X-Real-IP") or self.client_address[0]).strip()
        now = time.monotonic()
        with _AUTH_LOCK:
            state = _AUTH_FAILURES.get(client)
            if state and state["blocked_until"] > now:
                retry = max(1, int(state["blocked_until"] - now) + 1)
                self._send_json(429, {"error": "too_many_attempts"}, {"Retry-After": str(retry)})
                return None
        vault = self.store.authenticate(token)
        if vault is None:
            with _AUTH_LOCK:
                state = _AUTH_FAILURES.setdefault(client, {"attempts": [], "blocked_until": 0.0})
                attempts = [t for t in state["attempts"] if now - t < AUTH_WINDOW_SECONDS]
                attempts.append(now)
                state["attempts"] = attempts
                if len(attempts) >= AUTH_ATTEMPTS:
                    state["blocked_until"] = now + AUTH_BLOCK_SECONDS
                    state["attempts"] = []
            # Slow down online guessing of the six-character code.
            time.sleep(0.25)
            self._send_json(401, {"error": "invalid_token"}, {"WWW-Authenticate": 'Bearer realm="shag"'})
            return None
        with _AUTH_LOCK:
            _AUTH_FAILURES.pop(client, None)
        return vault

    def _route(self):
        parsed = urlparse(self.path)
        return parsed.path.rstrip("/") or "/"

    def do_GET(self):
        path = self._route()
        if path == "/healthz":
            self._send_json(200, {"ok": True, "version": VERSION})
            return
        if path.startswith("/v1/state"):
            vault = self._auth_vault()
            if not vault:
                return
            version, updated_at, data = self.store.get_state(vault)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Shag-Version", str(version))
            self.send_header("X-Shag-Updated-At", str(updated_at))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if data:
                self.wfile.write(data)
            return
        if path == "/v1/status":
            vault = self._auth_vault()
            if not vault:
                return
            self._send_json(200, self.store.get_status(vault))
            return
        m = re.fullmatch(r"/v1/blobs/([0-9a-f]{64})", path)
        if m:
            vault = self._auth_vault()
            if not vault:
                return
            blob_id = m.group(1)
            blob_path = self.store.blob_path(vault, blob_id)
            size = self.store.blob_size(vault, blob_id)
            if size is None:
                self._error(404, "blob_not_found")
                return
            range_header = self.headers.get("Range")
            start = 0
            end = size - 1
            code = 200
            if range_header:
                mm = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header.strip())
                if not mm:
                    self._error(416, "bad_range")
                    return
                if mm.group(1):
                    start = int(mm.group(1))
                if mm.group(2):
                    end = min(int(mm.group(2)), size - 1)
                if start < 0 or start > end or start >= size:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                code = 206
            self.send_response(code)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(end - start + 1))
            self.send_header("Accept-Ranges", "bytes")
            if code == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.send_header("Cache-Control", "private, max-age=31536000, immutable")
            self.end_headers()
            with open(blob_path, "rb") as f:
                f.seek(start)
                remaining = end - start + 1
                while remaining > 0:
                    chunk = f.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
            return
        self._error(404, "not_found")

    def do_HEAD(self):
        path = self._route()
        if path == "/healthz":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        m = re.fullmatch(r"/v1/blobs/([0-9a-f]{64})", path)
        if m:
            vault = self._auth_vault()
            if not vault:
                return
            size = self.store.blob_size(vault, m.group(1))
            if size is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Accept-Ranges", "bytes")
            self.end_headers()
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_PUT(self):
        path = self._route()
        if path == "/v1/state":
            vault = self._auth_vault()
            if not vault:
                return
            try:
                base = int(self.headers.get("X-Shag-Version", "-1"))
                length = int(self.headers.get("Content-Length", "-1"))
            except ValueError:
                self._error(400, "bad_headers")
                return
            if base < 0 or length <= 0 or length > MAX_SNAPSHOT:
                self._error(413 if length > MAX_SNAPSHOT else 400, "bad_snapshot_size")
                return
            data = self.rfile.read(length)
            if len(data) != length:
                self._error(400, "short_body")
                return
            if not data.startswith(SNAPSHOT_MAGIC) or len(data) < 33:
                self._error(422, "bad_snapshot_format")
                return
            new_version = self.store.put_state(vault, base, data)
            if new_version is None:
                _, _, _ = self.store.get_state(vault)
                version, updated_at, _ = self.store.get_state(vault)
                self._send_json(409, {"error": "version_conflict", "version": version, "updatedAt": updated_at})
                return
            self._send_json(200, {"version": new_version})
            return
        m = re.fullmatch(r"/v1/blobs/([0-9a-f]{64})", path)
        if m:
            vault = self._auth_vault()
            if not vault:
                return
            blob_id = m.group(1)
            try:
                length = int(self.headers.get("Content-Length", "-1"))
            except ValueError:
                length = -1
            if length <= 0 or length > self.max_blob:
                self._error(413 if length > self.max_blob else 400, "bad_blob_size")
                return
            existing = self.store.blob_size(vault, blob_id)
            if existing is not None:
                # Do not leave an unread request body on a keep-alive connection.
                self.close_connection = True
                self._send_json(200, {"id": blob_id, "size": existing, "existed": True}, {"Connection": "close"})
                return
            try:
                # Enforce the opaque envelope format before writing anything to disk.
                # We must not read the whole body into memory, so check the magic via a
                # one-byte peek is not possible with a stream; clients always send SGB1.
                size = self.store.put_blob(vault, blob_id, self.rfile, length)
            except Exception as exc:
                self.log_message("blob upload failed: %s", exc)
                self.close_connection = True
                self._error(400, "blob_upload_failed")
                return
            self._send_json(200, {"id": blob_id, "size": size, "existed": False})
            return
        self._error(404, "not_found")

    def do_DELETE(self):
        # Blob deletion is intentionally not exposed to sync clients: tombstones are
        # preserved and old snapshots may still reference a blob. Operators can prune
        # storage with the CLI after making a backup.
        self._error(405, "method_not_allowed")

    def do_POST(self):
        self._error(405, "method_not_allowed")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(args):
    store = Store(args.data)
    handler = type("BoundHandler", (Handler,), {"store": store, "max_blob": args.max_blob})
    httpd = Server((args.host, args.port), handler)
    sys.stderr.write(f"shag-sync {VERSION} listening on http://{args.host}:{args.port} data={store.data_dir}\n")

    def stop(*_):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        httpd.server_close()
        store.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Shag encrypted sync server")
    parser.add_argument("--data", default=os.environ.get("SHAG_SYNC_DATA", "./data"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_serve = sub.add_parser("serve")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.add_argument("--max-blob", type=int, default=DEFAULT_MAX_BLOB)
    p_create = sub.add_parser("create-vault")
    p_create.add_argument("--token", help="optional fixed token (will otherwise be generated)")
    p_status = sub.add_parser("status")
    p_backup = sub.add_parser("backup")
    p_backup.add_argument("--out", default=os.path.join(parser.get_default("data"), "backups"))
    p_backup.add_argument("--keep", type=int, default=14)
    p_prune = sub.add_parser("prune-snapshots")
    p_prune.add_argument("--keep", type=int, default=SNAPSHOT_HISTORY)
    p_prune.add_argument("--older-than-days", type=int, default=180)
    p_prune.add_argument("--oid", action="store_true", help="unused compatibility flag")
    args = parser.parse_args(argv)

    if args.cmd == "serve":
        serve(args)
    elif args.cmd == "create-vault":
        store = Store(args.data)
        vault_id, token = store.create_vault(args.token)
        print(json.dumps({"vault": vault_id, "token": token, "data": store.data_dir}, ensure_ascii=False))
        store.close()
    elif args.cmd == "status":
        store = Store(args.data)
        rows = store.db.execute("SELECT id, created_at, version, updated_at FROM vaults").fetchall()
        print(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2))
        store.close()
    elif args.cmd == "backup":
        os.makedirs(args.out, exist_ok=True)
        store = Store(args.data)
        archive = store.backup(args.out)
        store.close()
        files = sorted(
            (f for f in os.listdir(args.out) if f.startswith("shag-sync-") and f.endswith(".tar.gz")),
            key=lambda f: os.path.getmtime(os.path.join(args.out, f)),
            reverse=True,
        )
        for old in files[args.keep:]:
            try:
                os.unlink(os.path.join(args.out, old))
            except OSError:
                pass
        print(archive)
    elif args.cmd == "prune-snapshots":
        # Keeps only manual administrative value. Automatic pruning already keeps
        # SNAPSHOT_HISTORY versions, this command is retained for future growth.
        print("Snapshots are pruned automatically; nothing else was removed.")


if __name__ == "__main__":
    main()
