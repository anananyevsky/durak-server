#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Сервер онлайн-игры «Дурак»: WebSocket-комнаты + аккаунты (Neon Postgres / SQLite).

Запуск:  python server.py [порт]     (по умолчанию 8080, либо переменная окружения PORT)

Аккаунты:
  * если задана переменная окружения DATABASE_URL (Postgres/Neon) — данные хранятся там;
    иначе используется локальный файл SQLite (durak.db) — удобно для разработки и тестов;
  * POST /api/register  {"name","password","id"?,"coins"?,"wins"?,"losses"?,"draws"?}
  * POST /api/login     {"name","password"}
  * GET  /api/me        (Authorization: Bearer <token>)
  * POST /api/sync      {"coins","wins","losses","draws"} (Authorization: Bearer <token>)
  * POST /api/logout    (Authorization: Bearer <token>)
  * пароли хранятся как PBKDF2-SHA256 с солью, токены — только в виде SHA-256 хэша.

Онлайн-игра:
  * один из игроков создаёт комнату ({"t":"create"}) и получает 6-символьный код;
  * второй входит по коду ({"t":"join","code":"ABC123"});
  * сервер пересылает сообщения между двумя участниками комнаты ({"t":"relay","d":...});
  * если кто-то отключился, второй получает {"t":"peer_left"}.
Правила игры живут в приложении: хост хранит состояние партии и присылает его гостю.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import struct
import sys
import time

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
MAX_MESSAGE = 1024 * 1024
CODE_LENGTH = 6

PBKDF2_ITERATIONS = 120_000
NAME_RE = re.compile(r"^[\w \-]{2,20}$", re.UNICODE)
ID_RE = re.compile(r"^D-[A-Z0-9]{6}$")
DEFAULT_COINS = 1000
MAX_COINS = 10_000_000
MAX_STAT = 1_000_000

REASONS = {
    200: "OK",
    204: "No Content",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    500: "Internal Server Error",
}


def log(*args):
    print("[durak]", *args, flush=True)


# --------------------------------------------------------------------------
#  База данных: Postgres (Neon) через DATABASE_URL или SQLite для локальной разработки
# --------------------------------------------------------------------------

class Database:
    def __init__(self):
        self.dsn = os.environ.get("DATABASE_URL", "").strip()
        self.is_pg = bool(self.dsn)
        self.sqlite = None
        if not self.is_pg:
            path = os.environ.get("SQLITE_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "durak.db"))
            self.sqlite = sqlite3.connect(path, check_same_thread=False)
            self.sqlite.row_factory = sqlite3.Row

    def init(self):
        self.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            " id TEXT PRIMARY KEY,"
            " name TEXT NOT NULL,"
            " name_lower TEXT NOT NULL UNIQUE,"
            " pass_hash TEXT NOT NULL,"
            " coins INTEGER NOT NULL DEFAULT 1000,"
            " wins INTEGER NOT NULL DEFAULT 0,"
            " losses INTEGER NOT NULL DEFAULT 0,"
            " draws INTEGER NOT NULL DEFAULT 0,"
            " google_sub TEXT,"
            " email TEXT,"
            " created_at BIGINT NOT NULL,"
            " last_seen BIGINT NOT NULL)"
        )
        self.execute(
            "CREATE TABLE IF NOT EXISTS tokens ("
            " token_hash TEXT PRIMARY KEY,"
            " user_id TEXT NOT NULL,"
            " created_at BIGINT NOT NULL)"
        )
        self.execute(
            "CREATE TABLE IF NOT EXISTS friend_requests ("
            " from_id TEXT NOT NULL,"
            " to_id TEXT NOT NULL,"
            " created_at BIGINT NOT NULL,"
            " PRIMARY KEY (from_id, to_id))"
        )
        self.execute(
            "CREATE TABLE IF NOT EXISTS friendships ("
            " user_id TEXT NOT NULL,"
            " friend_id TEXT NOT NULL,"
            " created_at BIGINT NOT NULL,"
            " PRIMARY KEY (user_id, friend_id))"
        )

    def query(self, sql, params=()):
        """SELECT: возвращает список словарей."""
        if self.is_pg:
            import psycopg
            with psycopg.connect(self.dsn, autocommit=True) as conn:
                with conn.cursor() as cur:
                    cur.execute(sql.replace("?", "%s"), params)
                    cols = [d.name for d in cur.description]
                    return [dict(zip(cols, row)) for row in cur.fetchall()]
        cur = self.sqlite.execute(sql, params)
        rows = [dict(r) for r in cur.fetchall()]
        self.sqlite.commit()
        return rows

    def execute(self, sql, params=()):
        """INSERT/UPDATE/DELETE."""
        if self.is_pg:
            import psycopg
            with psycopg.connect(self.dsn, autocommit=True) as conn:
                with conn.cursor() as cur:
                    cur.execute(sql.replace("?", "%s"), params)
            return
        self.sqlite.execute(sql, params)
        self.sqlite.commit()


DB = Database()


def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS)
    return f"pbkdf2${PBKDF2_ITERATIONS}${salt}${digest.hex()}"


def verify_password(password, stored):
    try:
        _, iterations, salt, expected = stored.split("$")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(digest.hex(), expected)
    except Exception:
        return False


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


ADMIN_NAME = os.environ.get("ADMIN_NAME", "an").strip()
ADMIN_ID = os.environ.get("ADMIN_ID", "D-000001").strip().upper()


def ensure_admin_id():
    """Красивый ID для аккаунта администратора (по умолчанию «an» → D-000001)."""
    if not ADMIN_NAME or not ID_RE.match(ADMIN_ID):
        return
    rows = DB.query("SELECT * FROM users WHERE name_lower = ?", (ADMIN_NAME.lower(),))
    if not rows:
        return
    user = rows[0]
    if user["id"] == ADMIN_ID:
        return
    if DB.query("SELECT 1 FROM users WHERE id = ?", (ADMIN_ID,)):
        log("admin id is already taken:", ADMIN_ID)
        return
    old = user["id"]
    DB.execute("UPDATE users SET id = ? WHERE id = ?", (ADMIN_ID, old))
    DB.execute("UPDATE tokens SET user_id = ? WHERE user_id = ?", (ADMIN_ID, old))
    DB.execute("UPDATE friend_requests SET from_id = ? WHERE from_id = ?", (ADMIN_ID, old))
    DB.execute("UPDATE friend_requests SET to_id = ? WHERE to_id = ?", (ADMIN_ID, old))
    DB.execute("UPDATE friendships SET user_id = ? WHERE user_id = ?", (ADMIN_ID, old))
    DB.execute("UPDATE friendships SET friend_id = ? WHERE friend_id = ?", (ADMIN_ID, old))
    log("admin id:", old, "->", ADMIN_ID)


def clean_name(raw):
    name = " ".join(str(raw or "").split())
    if not NAME_RE.match(name):
        return None
    return name


def clean_password(raw):
    pw = str(raw or "")
    if not (4 <= len(pw) <= 64):
        return None
    return pw


def nn(value, default, cap):
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(0, min(cap, n))


def profile_of(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "coins": row["coins"],
        "wins": row["wins"],
        "losses": row["losses"],
        "draws": row["draws"],
    }


def new_user_id():
    for _ in range(10000):
        uid = "D-" + "".join(secrets.choice(ALPHABET) for _ in range(6))
        if not DB.query("SELECT id FROM users WHERE id = ?", (uid,)):
            return uid
    raise RuntimeError("no free user ids")


def issue_token(user_id):
    token = secrets.token_urlsafe(32)
    DB.execute(
        "INSERT INTO tokens (token_hash, user_id, created_at) VALUES (?, ?, ?)",
        (token_hash(token), user_id, int(time.time())),
    )
    return token


def user_by_token(token):
    if not token:
        return None
    rows = DB.query(
        "SELECT u.* FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?",
        (token_hash(token),),
    )
    return rows[0] if rows else None


def bearer_user(headers):
    auth = headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    return user_by_token(auth[7:].strip())


# --------------------------------------------------------------------------
#  Друзья и присутствие в сети
# --------------------------------------------------------------------------

ONLINE = {}  # user_id -> set of Conn (авторизованные WebSocket-подключения)


def push_to_user(user_id, obj):
    """Отправить событие всем открытым сокетам пользователя. True — если дошло хотя бы до одного."""
    sent = False
    for conn in list(ONLINE.get(user_id, ())):
        try:
            asyncio.run_coroutine_threadsafe(conn.send_json(obj), conn.loop)
            sent = True
        except Exception:
            pass
    return sent


def add_friendship(a, b):
    try:
        DB.execute(
            "INSERT INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)",
            (a, b, int(time.time())),
        )
    except Exception:
        pass


def api_friends(headers):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    uid = user["id"]
    friends = DB.query(
        "SELECT u.* FROM friendships f JOIN users u ON u.id = f.friend_id"
        " WHERE f.user_id = ? ORDER BY u.name_lower",
        (uid,),
    )
    incoming = DB.query(
        "SELECT u.* FROM friend_requests r JOIN users u ON u.id = r.from_id"
        " WHERE r.to_id = ? ORDER BY r.created_at",
        (uid,),
    )
    outgoing = DB.query(
        "SELECT u.* FROM friend_requests r JOIN users u ON u.id = r.to_id"
        " WHERE r.from_id = ? ORDER BY r.created_at",
        (uid,),
    )
    return 200, {
        "friends": [
            {"id": u["id"], "name": u["name"], "online": bool(ONLINE.get(u["id"]))} for u in friends
        ],
        "incoming": [{"id": u["id"], "name": u["name"]} for u in incoming],
        "outgoing": [{"id": u["id"], "name": u["name"]} for u in outgoing],
    }


def api_friend_request(headers, body):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    target_id = str(body.get("id") or "").strip().upper()
    if not ID_RE.match(target_id):
        return 404, {"error": "not_found"}
    if target_id == user["id"]:
        return 400, {"error": "self"}
    rows = DB.query("SELECT * FROM users WHERE id = ?", (target_id,))
    if not rows:
        return 404, {"error": "not_found"}
    target = rows[0]
    if DB.query("SELECT 1 FROM friendships WHERE user_id = ? AND friend_id = ?", (user["id"], target_id)):
        return 200, {"status": "already_friends"}
    if DB.query("SELECT 1 FROM friend_requests WHERE from_id = ? AND to_id = ?", (target_id, user["id"])):
        # Встречная заявка — сразу становимся друзьями.
        add_friendship(user["id"], target_id)
        add_friendship(target_id, user["id"])
        DB.execute(
            "DELETE FROM friend_requests WHERE (from_id = ? AND to_id = ?) OR (from_id = ? AND to_id = ?)",
            (user["id"], target_id, target_id, user["id"]),
        )
        push_to_user(target_id, {"t": "friend_accepted", "by": {"id": user["id"], "name": user["name"]}})
        return 200, {"status": "accepted"}
    if DB.query("SELECT 1 FROM friend_requests WHERE from_id = ? AND to_id = ?", (user["id"], target_id)):
        return 200, {"status": "pending"}
    DB.execute(
        "INSERT INTO friend_requests (from_id, to_id, created_at) VALUES (?, ?, ?)",
        (user["id"], target_id, int(time.time())),
    )
    push_to_user(target_id, {"t": "friend_request", "from": {"id": user["id"], "name": user["name"]}})
    return 200, {"status": "pending"}


def api_friend_accept(headers, body):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    target_id = str(body.get("id") or "").strip().upper()
    if not DB.query("SELECT 1 FROM friend_requests WHERE from_id = ? AND to_id = ?", (target_id, user["id"])):
        return 404, {"error": "no_request"}
    add_friendship(user["id"], target_id)
    add_friendship(target_id, user["id"])
    DB.execute(
        "DELETE FROM friend_requests WHERE (from_id = ? AND to_id = ?) OR (from_id = ? AND to_id = ?)",
        (user["id"], target_id, target_id, user["id"]),
    )
    push_to_user(target_id, {"t": "friend_accepted", "by": {"id": user["id"], "name": user["name"]}})
    return 200, {"ok": True}


def api_friend_decline(headers, body):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    target_id = str(body.get("id") or "").strip().upper()
    DB.execute("DELETE FROM friend_requests WHERE from_id = ? AND to_id = ?", (target_id, user["id"]))
    return 200, {"ok": True}


def api_friend_cancel(headers, body):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    target_id = str(body.get("id") or "").strip().upper()
    DB.execute("DELETE FROM friend_requests WHERE from_id = ? AND to_id = ?", (user["id"], target_id))
    return 200, {"ok": True}


def api_friend_remove(headers, body):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    target_id = str(body.get("id") or "").strip().upper()
    DB.execute(
        "DELETE FROM friendships WHERE (user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)",
        (user["id"], target_id, target_id, user["id"]),
    )
    DB.execute(
        "DELETE FROM friend_requests WHERE (from_id = ? AND to_id = ?) OR (from_id = ? AND to_id = ?)",
        (user["id"], target_id, target_id, user["id"]),
    )
    return 200, {"ok": True}


def api_friend_invite(headers, body):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    target_id = str(body.get("id") or "").strip().upper()
    code = str(body.get("code") or "").strip().upper()
    if not re.match(r"^[A-Z0-9]{4,8}$", code):
        return 400, {"error": "bad_code"}
    if not DB.query("SELECT 1 FROM friendships WHERE user_id = ? AND friend_id = ?", (user["id"], target_id)):
        return 403, {"error": "not_friends"}
    delivered = push_to_user(
        target_id,
        {"t": "invite", "from": {"id": user["id"], "name": user["name"]}, "code": code},
    )
    return 200, {"ok": True, "delivered": delivered}


def api_register(body):
    name = clean_name(body.get("name"))
    if not name:
        return 400, {"error": "bad_name"}
    password = clean_password(body.get("password"))
    if not password:
        return 400, {"error": "bad_password"}
    if DB.query("SELECT id FROM users WHERE name_lower = ?", (name.lower(),)):
        return 409, {"error": "name_taken"}
    uid = str(body.get("id") or "").strip().upper()
    if not ID_RE.match(uid) or DB.query("SELECT id FROM users WHERE id = ?", (uid,)):
        uid = new_user_id()
    coins = nn(body.get("coins"), DEFAULT_COINS, MAX_COINS)
    wins = nn(body.get("wins"), 0, MAX_STAT)
    losses = nn(body.get("losses"), 0, MAX_STAT)
    draws = nn(body.get("draws"), 0, MAX_STAT)
    now = int(time.time())
    try:
        DB.execute(
            "INSERT INTO users (id, name, name_lower, pass_hash, coins, wins, losses, draws,"
            " google_sub, email, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (uid, name, name.lower(), hash_password(password), coins, wins, losses, draws, None, None, now, now),
        )
    except Exception:
        # Гонка двух одновременных регистраций с одинаковым ником.
        if DB.query("SELECT id FROM users WHERE name_lower = ?", (name.lower(),)):
            return 409, {"error": "name_taken"}
        raise
    token = issue_token(uid)
    log("account registered", uid, name)
    return 200, {"token": token, "profile": profile_of(DB.query("SELECT * FROM users WHERE id = ?", (uid,))[0])}


def api_login(body):
    name = str(body.get("name") or "").strip().lower()
    password = str(body.get("password") or "")
    rows = DB.query("SELECT * FROM users WHERE name_lower = ?", (name,))
    if not rows or not verify_password(password, rows[0]["pass_hash"]):
        return 401, {"error": "invalid_credentials"}
    user = rows[0]
    DB.execute("UPDATE users SET last_seen = ? WHERE id = ?", (int(time.time()), user["id"]))
    token = issue_token(user["id"])
    log("account login", user["id"], user["name"])
    return 200, {"token": token, "profile": profile_of(user)}


def api_me(headers):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    return 200, {"profile": profile_of(user)}


def api_sync(headers, body):
    user = bearer_user(headers)
    if not user:
        return 401, {"error": "unauthorized"}
    coins = nn(body.get("coins"), user["coins"], MAX_COINS)
    wins = nn(body.get("wins"), user["wins"], MAX_STAT)
    losses = nn(body.get("losses"), user["losses"], MAX_STAT)
    draws = nn(body.get("draws"), user["draws"], MAX_STAT)
    DB.execute(
        "UPDATE users SET coins = ?, wins = ?, losses = ?, draws = ?, last_seen = ? WHERE id = ?",
        (coins, wins, losses, draws, int(time.time()), user["id"]),
    )
    updated = DB.query("SELECT * FROM users WHERE id = ?", (user["id"],))[0]
    return 200, {"profile": profile_of(updated)}


def api_logout(headers):
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token:
            DB.execute("DELETE FROM tokens WHERE token_hash = ?", (token_hash(token),))
    return 200, {"ok": True}


def handle_api(method, path, headers, body):
    try:
        data = json.loads(body.decode("utf-8")) if body else {}
        if not isinstance(data, dict):
            data = {}
    except Exception:
        return 400, {"error": "bad_json"}
    try:
        if path == "/api/register" and method == "POST":
            return api_register(data)
        if path == "/api/login" and method == "POST":
            return api_login(data)
        if path == "/api/me" and method == "GET":
            return api_me(headers)
        if path == "/api/sync" and method == "POST":
            return api_sync(headers, data)
        if path == "/api/logout" and method == "POST":
            return api_logout(headers)
        if path == "/api/friends" and method == "GET":
            return api_friends(headers)
        if path == "/api/friends/request" and method == "POST":
            return api_friend_request(headers, data)
        if path == "/api/friends/accept" and method == "POST":
            return api_friend_accept(headers, data)
        if path == "/api/friends/decline" and method == "POST":
            return api_friend_decline(headers, data)
        if path == "/api/friends/cancel" and method == "POST":
            return api_friend_cancel(headers, data)
        if path == "/api/friends/remove" and method == "POST":
            return api_friend_remove(headers, data)
        if path == "/api/friends/invite" and method == "POST":
            return api_friend_invite(headers, data)
        return 404, {"error": "not_found"}
    except Exception as exc:  # noqa: BLE001
        log("api error:", repr(exc))
        return 500, {"error": "server_error"}


def json_response(status, obj):
    if status == 204:
        return b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {REASONS.get(status, 'OK')}\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Connection: close\r\n\r\n"
    )
    return head.encode("ascii") + payload


# --------------------------------------------------------------------------
#  WebSocket
# --------------------------------------------------------------------------

def encode_frame(opcode, payload=b""):
    """Кадр WebSocket от сервера клиенту (без маскирования)."""
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header += struct.pack(">H", n)
    else:
        header.append(127)
        header += struct.pack(">Q", n)
    return bytes(header) + payload


class Conn:
    """Одно WebSocket-подключение."""

    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.room = None
        self.role = None
        self.name = ""
        self.closed = False
        self.user_id = None
        self.loop = asyncio.get_running_loop()
        self.send_lock = asyncio.Lock()

    async def send_frame(self, opcode, payload=b""):
        if self.closed:
            return
        try:
            async with self.send_lock:
                self.writer.write(encode_frame(opcode, payload))
                await self.writer.drain()
        except (ConnectionError, OSError):
            self.closed = True

    async def send_json(self, obj):
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        await self.send_frame(0x1, data)

    async def read_frame(self):
        head = await self.reader.readexactly(2)
        b1, b2 = head[0], head[1]
        opcode = b1 & 0x0F
        masked = b2 & 0x80
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack(">H", await self.reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", await self.reader.readexactly(8))[0]
        if length > MAX_MESSAGE:
            raise ValueError("message too big")
        mask = await self.reader.readexactly(4) if masked else None
        data = bytearray(await self.reader.readexactly(length))
        if mask:
            for i in range(length):
                data[i] ^= mask[i & 3]
        return opcode, bytes(data)


class Room:
    def __init__(self, code):
        self.code = code
        self.host = None
        self.guest = None

    def other(self, conn):
        return self.guest if conn is self.host else self.host


class Server:
    def __init__(self):
        self.rooms = {}

    # ------------------------- подключение -------------------------

    async def handle_client(self, reader, writer):
        peer = writer.get_extra_info("peername")
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
        except Exception:
            writer.close()
            return

        head, _, rest = raw.partition(b"\r\n\r\n")
        lines = head.decode("latin1").split("\r\n")
        request = lines[0].split(" ") if lines else [""]
        method = request[0].upper() if request else "GET"
        path = request[1].split("?", 1)[0] if len(request) > 1 else "/"
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()

        # --- HTTP API аккаунтов ---
        if path.startswith("/api/"):
            try:
                length = int(headers.get("content-length", "0") or "0")
            except ValueError:
                length = 0
            length = max(0, min(MAX_MESSAGE, length))
            body = rest
            try:
                while len(body) < length:
                    chunk = await asyncio.wait_for(reader.read(length - len(body)), timeout=10)
                    if not chunk:
                        break
                    body += chunk
            except Exception:
                pass
            if method == "OPTIONS":
                writer.write(json_response(204, {}))
            else:
                status, obj = await asyncio.to_thread(handle_api, method, path, headers, body[:length])
                writer.write(json_response(status, obj))
            try:
                await writer.drain()
            except Exception:
                pass
            writer.close()
            return

        key = headers.get("sec-websocket-key")
        if not key or "upgrade" not in headers.get("connection", "").lower():
            # Обычный HTTP-запрос (например, открыли адрес в браузере) — показываем заглушку.
            body = "Durak server is running. Connect from the Durak app via ws://<address>:<port>".encode("utf-8")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
            try:
                await writer.drain()
            except Exception:
                pass
            writer.close()
            return

        accept = base64.b64encode(hashlib.sha1((key + GUID).encode("ascii")).digest()).decode("ascii")
        writer.write(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
        )
        try:
            await writer.drain()
        except Exception:
            writer.close()
            return

        conn = Conn(reader, writer)
        log("connected", peer)
        try:
            while not conn.closed:
                opcode, payload = await conn.read_frame()
                if opcode == 0x8:  # close
                    await conn.send_frame(0x8, payload[:2] if len(payload) >= 2 else b"")
                    break
                if opcode == 0x9:  # ping
                    await conn.send_frame(0xA, payload)
                    continue
                if opcode == 0xA:  # pong
                    continue
                if opcode == 0x1:  # text
                    await self.handle_text(conn, payload)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
            pass
        except Exception as exc:  # noqa: BLE001
            log("error:", repr(exc))
        finally:
            self.leave(conn)
            self.unregister_presence(conn)
            conn.closed = True
            try:
                writer.close()
            except Exception:
                pass
            log("disconnected", peer)

    # ------------------------- протокол -------------------------

    async def handle_text(self, conn, payload):
        try:
            obj = json.loads(payload.decode("utf-8"))
        except Exception:
            return
        if not isinstance(obj, dict):
            return
        kind = obj.get("t")
        if kind == "create":
            await self.create_room(conn, obj)
        elif kind == "join":
            await self.join_room(conn, obj)
        elif kind == "relay":
            await self.relay(conn, obj)
        elif kind == "leave":
            self.leave(conn)
        elif kind == "auth":
            await self.auth_conn(conn, obj)

    async def auth_conn(self, conn, obj):
        """Авторизация WebSocket по токену аккаунта: нужна для уведомлений о друзьях и приглашениях."""
        token = str(obj.get("token") or "").strip()
        try:
            user = await asyncio.to_thread(user_by_token, token)
        except Exception as exc:  # noqa: BLE001
            log("auth error:", repr(exc))
            user = None
        if not user:
            await conn.send_json({"t": "auth_error"})
            return
        self.unregister_presence(conn)
        conn.user_id = user["id"]
        ONLINE.setdefault(conn.user_id, set()).add(conn)
        await conn.send_json({"t": "auth_ok", "id": user["id"], "name": user["name"]})

    def unregister_presence(self, conn):
        uid = conn.user_id
        if uid:
            conns = ONLINE.get(uid)
            if conns is not None:
                conns.discard(conn)
                if not conns:
                    ONLINE.pop(uid, None)
        conn.user_id = None

    def new_code(self):
        for _ in range(10000):
            code = "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))
            if code not in self.rooms:
                return code
        raise RuntimeError("no free room codes")

    async def create_room(self, conn, obj):
        self.leave(conn)
        code = self.new_code()
        room = Room(code)
        room.host = conn
        conn.room = room
        conn.role = "host"
        conn.name = str(obj.get("name") or "Host")[:24]
        self.rooms[code] = room
        log("room created", code, "by", conn.name)
        await conn.send_json({"t": "created", "code": code})

    async def join_room(self, conn, obj):
        code = str(obj.get("code") or "").strip().upper()
        name = str(obj.get("name") or "Guest")[:24]
        room = self.rooms.get(code)
        if room is None or room.host is None:
            await conn.send_json({"t": "error", "code": "room_not_found"})
            return
        if room.guest is not None and room.guest is not conn:
            await conn.send_json({"t": "error", "code": "room_full"})
            return
        if conn.room is not None and conn.room is not room:
            self.leave(conn)
        room.guest = conn
        conn.room = room
        conn.role = "guest"
        conn.name = name
        log("room joined", code, "by", name)
        await conn.send_json({"t": "joined", "code": code, "hostName": room.host.name})
        if room.host is not None:
            await room.host.send_json({"t": "peer", "name": name})

    async def relay(self, conn, obj):
        room = conn.room
        if room is None:
            return
        other = room.other(conn)
        if other is not None and not other.closed:
            await other.send_json({"t": "relay", "d": obj.get("d")})

    def leave(self, conn):
        room = conn.room
        if room is None:
            return
        conn.room = None
        other = room.other(conn)
        if conn is room.host:
            if self.rooms.get(room.code) is room:
                del self.rooms[room.code]
            room.host = None
            if other is not None:
                other.room = None
                if not other.closed:
                    asyncio.create_task(other.send_json({"t": "peer_left"}))
            log("room closed", room.code)
        else:
            room.guest = None
            if other is not None and not other.closed:
                asyncio.create_task(other.send_json({"t": "peer_left"}))
            log("guest left", room.code)
        conn.role = None


def local_addresses():
    result = []
    # Сначала адрес основного сетевого интерфейса (через него идёт интернет) — он обычно и нужен телефону.
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))
        ip = probe.getsockname()[0]
        probe.close()
        if not ip.startswith("127."):
            result.append(ip)
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in result:
                result.append(ip)
    except OSError:
        pass
    return result


async def main():
    try:  # чтобы русские имена в логах не превращались в «???» в консоли Windows
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        DB.init()
        log("database:", "Postgres (DATABASE_URL)" if DB.is_pg else "SQLite (durak.db)")
        ensure_admin_id()
    except Exception as exc:  # noqa: BLE001
        log("database init error:", repr(exc))
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8080"))
    server = Server()
    tcp = await asyncio.start_server(server.handle_client, "0.0.0.0", port)
    log(f"Server started on port {port}")
    for i, ip in enumerate(local_addresses()):
        label = "LAN address for the app" if i == 0 else "another network interface (if the first does not work)"
        log(f"  {label}: ws://{ip}:{port}")
    log(f"  On this computer / Android emulator: ws://127.0.0.1:{port}  (emulator: ws://10.0.2.2:{port})")
    log("Press Ctrl+C to stop.")
    async with tcp:
        await tcp.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log("Stopped")
