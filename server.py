#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WebSocket-сервер для онлайн-игры «Дурак».

Только стандартная библиотека Python 3.8+, ничего доустанавливать не нужно.
Запуск:  python server.py [порт]     (по умолчанию 8080, либо переменная окружения PORT)

Как это работает:
  * один из игроков создаёт комнату ({"t":"create"}) и получает 6-символьный код;
  * второй входит по коду ({"t":"join","code":"ABC123"});
  * сервер пересылает сообщения между двумя участниками комнаты ({"t":"relay","d":...});
  * если кто-то отключился, второй получает {"t":"peer_left"}.
Правила игры живут в приложении: хост хранит состояние партии и присылает его гостю.
"""
import asyncio
import base64
import hashlib
import json
import os
import secrets
import socket
import struct
import sys

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
MAX_MESSAGE = 1024 * 1024
CODE_LENGTH = 6


def log(*args):
    print("[durak]", *args, flush=True)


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

        lines = raw.decode("latin1").split("\r\n")
        request = lines[0].split(" ") if lines else [""]
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()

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
