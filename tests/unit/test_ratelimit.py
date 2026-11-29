"""Rate limiting: per-IP windows, scan bucket, failed-auth lockout, proxies, failure modes."""
import asyncio
import types

import pytest

import main
from app.ratelimit import RateLimiter, client_ip, is_scan_request
from fakekit import API_KEY, FakeRedis

WINDOW = 60


@pytest.fixture
def clock(monkeypatch):
    """Controllable time for the fake Redis."""
    state = types.SimpleNamespace(now=1_000_000.0)
    state.advance = lambda seconds: setattr(state, "now", state.now + seconds)
    monkeypatch.setattr(FakeRedis, "clock", staticmethod(lambda: state.now))
    return state


@pytest.fixture
def limits(app_state, clock, monkeypatch):
    """Small limits so tests need only a few requests."""
    s = app_state.settings
    monkeypatch.setattr(s, "rate_limit_enabled", True)
    monkeypatch.setattr(s, "rate_limit_seconds", WINDOW)
    monkeypatch.setattr(s, "rate_limit_times", 5)
    monkeypatch.setattr(s, "rate_limit_scan_times", 2)
    monkeypatch.setattr(s, "rate_limit_auth_failures", 3)
    monkeypatch.setattr(s, "rate_limit_trust_forwarded", False)
    return s


def post_small_file(client, **kw):
    return client.post("/scan/test", files={"file": ("a.txt", b"hello")}, **kw)


# ----------------------------------------------------- general limit -------

def test_responses_carry_rate_limit_headers(client, limits):
    first, second = client.get("/stats"), client.get("/stats")
    assert first.headers["X-RateLimit-Limit"] == "5"
    assert (first.headers["X-RateLimit-Remaining"], second.headers["X-RateLimit-Remaining"]) == ("4", "3")
    assert 1 <= int(first.headers["X-RateLimit-Reset"]) <= WINDOW


def test_requests_over_the_limit_get_429_with_retry_after(client, limits):
    assert [client.get("/stats").status_code for _ in range(5)] == [200] * 5
    r = client.get("/stats")
    assert r.status_code == 429
    assert "Too many requests" in r.json()["detail"]
    assert 1 <= int(r.headers["Retry-After"]) <= WINDOW
    assert r.headers["X-RateLimit-Remaining"] == "0"


def test_limit_applies_before_the_endpoint_runs(client, limits, app_state):
    for _ in range(5):
        client.get("/stats")
    before = app_state.clamd.bytes_received
    assert post_small_file(client).status_code == 429
    assert app_state.clamd.bytes_received == before            # nothing was scanned


def test_window_resets_after_it_elapses(client, limits, clock):
    for _ in range(6):
        client.get("/stats")
    assert client.get("/stats").status_code == 429
    clock.advance(WINDOW + 1)
    assert client.get("/stats").status_code == 200


def test_window_is_fixed_from_the_first_request(client, limits, clock):
    client.get("/stats")
    clock.advance(40)
    for _ in range(5):
        client.get("/stats")
    r = client.get("/stats")
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) == 20                  # 60 - 40, not a fresh 60


def test_unauthenticated_requests_are_limited_too(anon_client, limits):
    codes = [anon_client.get("/stats").status_code for _ in range(7)]
    assert codes[:5] == [401, 401, 401, 401, 401] and codes[5:] == [429, 429]


def test_every_counter_has_an_expiry(client, limits, app_state):
    client.get("/stats")
    post_small_file(client)
    client.get("/stats", headers={"X-API-Key": "wrong-wrong-wrong"})
    redis = app_state.scanner.redis
    keys = [k for k in redis.kv if k.startswith("rl:")]
    assert {k.split(":")[1] for k in keys} == {"all", "scan", "authfail"}
    for key in keys:
        assert 0 < redis.expiry[key] - redis.clock() <= WINDOW, f"{key} has no/oversized TTL"


def test_disabled_limiter_does_nothing(client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_enabled", False)
    codes = [client.get("/stats") for _ in range(20)]
    assert all(r.status_code == 200 for r in codes)
    assert "X-RateLimit-Limit" not in codes[0].headers


# -------------------------------------------------------- scan bucket ------

def test_scan_creating_requests_have_their_own_tighter_limit(client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    assert [post_small_file(client).status_code for _ in range(2)] == [200, 200]
    r = post_small_file(client)
    assert r.status_code == 429
    assert r.headers["X-RateLimit-Limit"] == "2"
    assert client.get("/stats").status_code == 200              # other endpoints unaffected
    assert client.get("/scan/nope").status_code == 404


def test_upload_init_and_complete_count_as_scan_requests(client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()
    assert client.post(f"/upload/{uid}/complete", json=[{"PartNumber": 1}]).status_code == 400
    assert client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).status_code == 429


def test_presigned_part_urls_use_the_general_limit_only(client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    uid = client.post("/upload/init", json={"filename": "a.zip", "file_size": 1}).json()
    # a 1 GB upload needs hundreds of these; they must not hit the scan limit
    assert all(client.get(f"/upload/{uid}/part/{n}").status_code == 200 for n in range(1, 11))


@pytest.mark.parametrize("method,path,expected", [
    ("POST", "/scan", True), ("POST", "/scan/test", True), ("POST", "/upload/init", True),
    ("POST", "/upload/upload_1_abc/complete", True),
    ("GET", "/scan", False), ("GET", "/scan/abc", False), ("GET", "/stats", False),
    ("GET", "/upload/abc/part/1", False), ("POST", "/scan/abc/extra", False),
    ("POST", "/upload/a/b/complete", False),
])
def test_is_scan_request(method, path, expected):
    assert is_scan_request(method, path) is expected


# ------------------------------------------------------ client identity ----

def test_forwarded_header_is_ignored_by_default_so_it_cannot_be_spoofed(client, limits):
    for i in range(5):
        assert client.get("/stats", headers={"X-Forwarded-For": f"10.0.0.{i}"}).status_code == 200
    assert client.get("/stats", headers={"X-Forwarded-For": "10.9.9.9"}).status_code == 429


def test_each_client_ip_has_its_own_budget_behind_a_trusted_proxy(client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_trust_forwarded", True)
    a, b = {"X-Forwarded-For": "1.1.1.1"}, {"X-Forwarded-For": "2.2.2.2"}
    for _ in range(5):
        client.get("/stats", headers=a)
    assert client.get("/stats", headers=a).status_code == 429
    assert client.get("/stats", headers=b).status_code == 200


def test_trusted_proxy_uses_the_last_forwarded_entry(client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_trust_forwarded", True)
    # a client-supplied first entry must not let it dodge its real address
    for i in range(5):
        client.get("/stats", headers={"X-Forwarded-For": f"fake-{i}, 1.1.1.1"})
    assert client.get("/stats", headers={"X-Forwarded-For": "fake-x, 1.1.1.1"}).status_code == 429


def test_client_ip_helper():
    req = types.SimpleNamespace(headers={"x-forwarded-for": "a, b, c"}, client=types.SimpleNamespace(host="9.9.9.9"))
    assert client_ip(req, trust_forwarded=False) == "9.9.9.9"
    assert client_ip(req, trust_forwarded=True) == "c"
    assert client_ip(types.SimpleNamespace(headers={}, client=None), True) == "unknown"


# --------------------------------------------------- failed-auth lockout ---

def test_repeated_wrong_keys_lock_the_client_out(anon_client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    bad = {"X-API-Key": "wrong-wrong-wrong-wrong"}
    assert [anon_client.get("/stats", headers=bad).status_code for _ in range(3)] == [403, 403, 403]
    r = anon_client.get("/stats", headers=bad)
    assert r.status_code == 429 and 1 <= int(r.headers["Retry-After"]) <= WINDOW
    # even the correct key is refused while locked out: guessing gets no feedback
    assert anon_client.get("/stats", headers={"X-API-Key": API_KEY}).status_code == 429


def test_lockout_ends_when_the_window_expires(anon_client, limits, clock, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    for _ in range(4):
        anon_client.get("/stats", headers={"X-API-Key": "wrong-wrong-wrong-wrong"})
    assert anon_client.get("/stats", headers={"X-API-Key": API_KEY}).status_code == 429
    clock.advance(WINDOW + 1)
    assert anon_client.get("/stats", headers={"X-API-Key": API_KEY}).status_code == 200


def test_successful_requests_never_count_towards_the_lockout(client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    assert all(client.get("/stats").status_code == 200 for _ in range(20))


def test_missing_key_is_not_counted_as_a_failed_guess(anon_client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    assert all(anon_client.get("/stats").status_code == 401 for _ in range(10))
    assert anon_client.get("/stats", headers={"X-API-Key": API_KEY}).status_code == 200


def test_lockout_applies_to_all_protected_endpoints(anon_client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    monkeypatch.setattr(limits, "rate_limit_scan_times", 100)   # failures must reach the auth check
    for _ in range(3):
        anon_client.post("/scan/test", headers={"X-API-Key": "nope-nope-nope-nope"})
    assert anon_client.get("/scan/x", headers={"X-API-Key": API_KEY}).status_code == 429


def test_lockout_is_per_client(anon_client, limits, monkeypatch):
    monkeypatch.setattr(limits, "rate_limit_times", 100)
    monkeypatch.setattr(limits, "rate_limit_trust_forwarded", True)
    for _ in range(4):
        anon_client.get("/stats", headers={"X-API-Key": "nope-nope-nope-nope", "X-Forwarded-For": "6.6.6.6"})
    assert anon_client.get("/stats", headers={"X-API-Key": API_KEY, "X-Forwarded-For": "6.6.6.6"}).status_code == 429
    assert anon_client.get("/stats", headers={"X-API-Key": API_KEY, "X-Forwarded-For": "7.7.7.7"}).status_code == 200


# ------------------------------------------------------- failure mode ------

class _BrokenRedis:
    def pipeline(self, *a, **kw):
        raise ConnectionError("redis is down")

    async def get(self, *a):
        raise ConnectionError("redis is down")


def test_limiter_fails_open_when_redis_is_unavailable(client, anon_client, limits, monkeypatch):
    monkeypatch.setattr(main.limiter, "_get_redis", lambda: _BrokenRedis())
    assert client.get("/stats").status_code == 200
    assert post_small_file(client).status_code == 200
    # authentication itself still works and still rejects wrong keys
    assert anon_client.get("/stats", headers={"X-API-Key": "wrong-wrong-wrong"}).status_code == 403


# ----------------------------------------------------- limiter internals ---

def test_concurrent_hits_are_counted_exactly(app_state, limits):
    limiter = RateLimiter(lambda: app_state.scanner.redis, limits)

    async def burst():
        return await asyncio.gather(*[limiter.hit("all", "1.2.3.4", 10) for _ in range(25)])

    decisions = asyncio.run(burst())
    assert sum(d.allowed for d in decisions) == 10
    assert sorted(d.remaining for d in decisions)[:15] == [0] * 15


def test_peek_does_not_count(app_state, limits):
    limiter = RateLimiter(lambda: app_state.scanner.redis, limits)

    async def run():
        for _ in range(5):
            assert (await limiter.peek("authfail", "ip", 3)).allowed
        await limiter.hit("authfail", "ip", 3)
        await limiter.hit("authfail", "ip", 3)
        assert (await limiter.peek("authfail", "ip", 3)).allowed
        await limiter.hit("authfail", "ip", 3)
        return await limiter.peek("authfail", "ip", 3)

    assert asyncio.run(run()).allowed is False


def test_a_counter_missing_its_ttl_is_repaired(app_state, limits):
    redis = app_state.scanner.redis
    redis.kv["rl:all:ip"] = 3                      # simulate a key that lost its expiry
    limiter = RateLimiter(lambda: redis, limits)
    decision = asyncio.run(limiter.hit("all", "ip", 10))
    assert redis.expiry["rl:all:ip"] > redis.clock()
    assert decision.retry_after <= WINDOW
