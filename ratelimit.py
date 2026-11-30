# simple time window rate limiter, keeps track of each ip on its own

import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, limit=10, window=1.0, clock=time.monotonic):
        self.limit = limit
        self.window = window
        self.clock = clock
        self.hits = defaultdict(deque)

    def allow(self, ip):
        # drop hits that are older than the window, then see if there is room
        now = self.clock()
        hits = self.hits[ip]
        while hits and now - hits[0] >= self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(now)
        return True
