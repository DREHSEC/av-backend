"""Test doubles shared by the unit tests: S3, Redis (with expiry + a controllable
clock) and a clamd that speaks PING / VERSION / INSTREAM."""
import asyncio
import math
import struct
import threading
import time
import types

from zipkit import EICAR

API_KEY = "unit-test-api-key-0123456789"
ZIP_PASSWORD = "unit-test-zip-password"


class FakeS3Error(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class BigObject:
    """Stand-in for a large stored object (we keep its size, not its bytes)."""
    def __init__(self, size):
        self.size = size


class _FakeResponse:
    def __init__(self, data):
        self._data = data

    def stream(self, size=1024 * 1024):
        view = memoryview(self._data)
        for i in range(0, len(view), size):
            yield bytes(view[i:i + size])

    def close(self):
        pass

    def release_conn(self):
        pass


class FakeMinio:
    """Just enough of the minio client for app.storage. Like the real one it
    reads streams and rejects a declared length that does not match."""
    KEEP_UP_TO = 1024 * 1024

    def __init__(self, *args, **kwargs):
        self.objects = {}

    def bucket_exists(self, bucket):
        return True

    def make_bucket(self, bucket):
        pass

    def put_object(self, bucket, name, data, length, **kw):
        total, kept = 0, bytearray()
        while True:
            chunk = data.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total <= self.KEEP_UP_TO:
                kept += chunk
        if total != length:
            raise ValueError(f"data size mismatch: declared {length}, got {total}")
        self.objects[name] = bytes(kept) if total <= self.KEEP_UP_TO else BigObject(total)

    def get_object(self, bucket, name):
        if name not in self.objects:
            raise FakeS3Error("NoSuchKey")
        return _FakeResponse(self.objects[name])

    def remove_object(self, bucket, name):
        self.objects.pop(name, None)

    def presigned_put_object(self, bucket, name, expires=None):
        return f"http://localhost:9020/{bucket}/{name}?X-Amz-Signature=fake"


class _FakePipeline:
    """Queues commands like a MULTI/EXEC pipeline and returns all results."""

    def __init__(self, redis):
        self._redis, self._ops = redis, []

    def __getattr__(self, name):
        def queue(*args, **kwargs):
            self._ops.append((name, args, kwargs))
            return self
        return queue

    async def execute(self):
        return [await getattr(self._redis, n)(*a, **kw) for n, a, kw in self._ops]


class FakeRedis:
    """Minimal async Redis (decode_responses=True semantics) with key expiry.

    `FakeRedis.clock` is the time source; tests replace it to move through
    rate-limit windows instantly.
    """
    clock = staticmethod(time.time)

    def __init__(self, *args, **kwargs):
        self.kv, self.hashes, self.expiry = {}, {}, {}

    def _alive(self, key):
        deadline = self.expiry.get(key)
        if deadline is not None and self.clock() >= deadline:
            self.kv.pop(key, None)
            self.expiry.pop(key, None)
        return key in self.kv

    async def get(self, key):
        return str(self.kv[key]) if self._alive(key) else None

    async def set(self, key, value, ex=None):
        self.kv[key] = value
        if ex is not None:
            self.expiry[key] = self.clock() + ex
        else:
            self.expiry.pop(key, None)

    async def incr(self, key):
        self._alive(key)
        self.kv[key] = int(self.kv.get(key, 0)) + 1
        return self.kv[key]

    async def expire(self, key, seconds, nx=False):
        if not self._alive(key) or (nx and key in self.expiry):
            return 0
        self.expiry[key] = self.clock() + seconds
        return 1

    async def ttl(self, key):
        if not self._alive(key):
            return -2
        if key not in self.expiry:
            return -1
        return max(0, math.ceil(self.expiry[key] - self.clock()))

    async def hincrby(self, name, key, amount=1):
        h = self.hashes.setdefault(name, {})
        h[key] = h.get(key, 0) + amount
        return h[key]

    async def hgetall(self, name):
        return {k: str(v) for k, v in self.hashes.get(name, {}).items()}

    async def scan_iter(self, match="*"):
        import fnmatch
        for key in list(self.kv):
            if self._alive(key) and fnmatch.fnmatch(key, match):
                yield key

    def pipeline(self, transaction=True):
        return _FakePipeline(self)


class FakeClamd:
    """A tiny clamd: speaks PING / VERSION / INSTREAM over TCP in a thread.

    mode: "normal" (EICAR -> FOUND, else OK), "error" (ERROR reply),
          "hang" (never answers).
    """

    def __init__(self):
        self.mode = "normal"
        self.received = []          # small payloads seen by INSTREAM (<= 1 MB)
        self.bytes_received = 0     # total bytes streamed in
        self.port = None
        self._loop = asyncio.new_event_loop()
        self._server = None
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)

    def start(self):
        self._thread.start()
        self._server = asyncio.run_coroutine_threadsafe(
            asyncio.start_server(self._handle, "127.0.0.1", 0), self._loop).result(5)
        self.port = self._server.sockets[0].getsockname()[1]

    def stop(self):
        """Stop listening (connections to the port are then refused)."""
        if self._server is not None:
            self._loop.call_soon_threadsafe(self._server.close)
            self._server = None

    def shutdown(self):
        self.stop()

        async def _cancel_pending():
            for task in asyncio.all_tasks() - {asyncio.current_task()}:
                task.cancel()
            await asyncio.sleep(0.05)

        asyncio.run_coroutine_threadsafe(_cancel_pending(), self._loop).result(5)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(5)

    async def _handle(self, reader, writer):
        try:
            cmd = await reader.readuntil(b"\0")
            if cmd == b"zPING\0":
                reply = b"PONG\0"
            elif cmd == b"zVERSION\0":
                reply = b"ClamAV 1.5.5/28194/Tue Nov 25 06:26:59 2026\0"
            elif cmd == b"zINSTREAM\0":
                small, tail, found, total = bytearray(), b"", False, 0
                while True:
                    (n,) = struct.unpack("!I", await reader.readexactly(4))
                    if n == 0:
                        break
                    chunk = await reader.readexactly(n)
                    total += n
                    if total <= 1024 * 1024:
                        small += chunk
                    window = tail + chunk            # EICAR may span two chunks
                    found = found or EICAR in window
                    tail = window[-(len(EICAR) - 1):]
                self.bytes_received += total
                if total <= 1024 * 1024:
                    self.received.append(bytes(small))
                if self.mode == "hang":
                    await asyncio.sleep(60)
                if self.mode == "error":
                    reply = b"INSTREAM size limit exceeded. ERROR\0"
                elif found:
                    reply = b"stream: Eicar-Signature FOUND\0"
                else:
                    reply = b"stream: OK\0"
            else:
                reply = b"UNKNOWN COMMAND\0"
            writer.write(reply)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            try:
                writer.close()
            except RuntimeError:    # loop already closed during shutdown
                pass
