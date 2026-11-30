from ratelimit import RateLimiter


def test_blocks_after_the_limit():
    limiter = RateLimiter(limit=3, window=1.0, clock=lambda: 0.0)
    assert [limiter.allow("a") for _ in range(4)] == [True, True, True, False]


def test_window_resets():
    now = [0.0]
    limiter = RateLimiter(limit=1, window=1.0, clock=lambda: now[0])
    assert limiter.allow("a")
    assert not limiter.allow("a")
    now[0] = 1.1
    assert limiter.allow("a")


def test_ips_are_counted_separately():
    limiter = RateLimiter(limit=1, window=1.0, clock=lambda: 0.0)
    assert limiter.allow("a")
    assert limiter.allow("b")
