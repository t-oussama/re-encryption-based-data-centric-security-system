"""Rotation scheduler: timers + a bounded worker pool.

Timers are kept in one heap served by a single dispatcher thread. Each (fileId, chunkId,
kind) timer is replaced when re-scheduled; stale heap entries are skipped on pop.
"""
import heapq
import itertools
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

log = logging.getLogger('ta.scheduler')

DEADLINE = 'deadline'   # hard end of an access window: rotation is forced
LAZY = 'lazy'           # soft timer: fires once every reader has reported (lazy policy)
RETRY = 'retry'         # a rotation could not be completed: try again
WRITE = 'write-expiry'  # a signed chunk write was never confirmed: reconcile it with the node


class Scheduler:
    def __init__(self, config, ta):
        scheduling = config.get('scheduling') or {}
        # Backward compatibility: `lazy: true|false` + `lastAccessTimeOffset`
        if 'policy' in scheduling:
            self.policy = scheduling['policy']
        else:
            self.policy = 'lazy' if scheduling.get('lazy') else 'strict'
        if self.policy not in ('strict', 'lazy', 'ttl-afu'):
            raise ValueError(f"unknown re-encryption scheduling policy '{self.policy}'")
        self.maxAccessWindow = float(scheduling.get('maxAccessWindow', scheduling.get('lastAccessTimeOffset', 300)))
        self.lazyDelay = float(scheduling.get('lazyDelay', scheduling.get('lastAccessTimeOffset', 30)))
        if self.maxAccessWindow <= 0 or self.lazyDelay < 0:
            raise ValueError('maxAccessWindow must be > 0 and lazyDelay must be >= 0')
        if self.policy == 'lazy' and self.lazyDelay > self.maxAccessWindow:
            log.warning('lazyDelay (%s) exceeds maxAccessWindow (%s): the window end will win',
                        self.lazyDelay, self.maxAccessWindow)

        self.ta = ta
        self.workers = max(1, int(config.get('workers', 4)))
        self.pool = ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix='rotation')
        self.retryAttempts = max(1, int((config.get('retry') or {}).get('maxAttempts', 5)))
        self.retryDelay = float((config.get('retry') or {}).get('delay', 1.0))

        self._cond = threading.Condition()
        self._heap = []
        self._timers = {}
        self._seq = itertools.count()
        self._thread = threading.Thread(target=self._run, name='scheduler', daemon=True)
        self._running = False

    # ---------------------------------------------------------------- life cycle
    def start(self):
        with self._cond:
            self._running = True
        self._thread.start()

    def shutdown(self, wait=True):
        with self._cond:
            self._running = False
            self._cond.notify_all()
        self._thread.join(timeout=5)
        self.pool.shutdown(wait=wait)

    # ---------------------------------------------------------------- timers
    def schedule(self, fileId, chunkId, at, kind):
        """(Re)arm the timer of `kind` for a chunk; returns the previous due time or None."""
        key = (fileId, chunkId, kind)
        with self._cond:
            previous = self._timers.get(key)
            self._timers[key] = at
            heapq.heappush(self._heap, (at, next(self._seq), fileId, chunkId, kind))
            self._cond.notify_all()
        return previous

    def cancel(self, fileId, chunkId, kind):
        with self._cond:
            self._timers.pop((fileId, chunkId, kind), None)

    def pendingTimers(self):
        with self._cond:
            return dict(self._timers)

    def _run(self):
        while True:
            with self._cond:
                if not self._running:
                    return
                now = time.time()
                fired = []
                while self._heap and self._heap[0][0] <= now:
                    at, _, fileId, chunkId, kind = heapq.heappop(self._heap)
                    if self._timers.get((fileId, chunkId, kind)) == at:
                        del self._timers[(fileId, chunkId, kind)]
                        fired.append((fileId, chunkId, kind))
                for item in fired:
                    self.pool.submit(self._guard, self.ta.onTimer, *item)
                timeout = max(0.05, self._heap[0][0] - time.time()) if self._heap else 1.0
                self._cond.wait(timeout=timeout)

    # ---------------------------------------------------------------- tasks
    def submit(self, fn, *args):
        self.pool.submit(self._guard, fn, *args)

    @staticmethod
    def _guard(fn, *args):
        try:
            fn(*args)
        except Exception:
            log.exception('scheduled task %s failed', getattr(fn, '__name__', fn))
