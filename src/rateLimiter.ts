export class StopError extends Error {
  constructor(message = 'Job stopped') {
    super(message);
    this.name = 'StopError';
  }
}

export class BudgetError extends Error {
  constructor(message = 'Request budget reached') {
    super(message);
    this.name = 'BudgetError';
  }
}

export class TargetRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TargetRequestError';
  }
}

export function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(new StopError());
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new StopError());
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new StopError());
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

// Spaces request starts at a fixed minimum interval (1000 / requestsPerSecond).
// Scheduling uses the monotonic performance clock so a wall-clock adjustment
// cannot collapse or reorder slots. After each timer wake the deadline is
// checked again because timers are allowed to fire slightly early, and the
// minimum interval is also measured from the previous actual grant so a late
// timer wake cannot release several queued waiters at once.
export class RateLimiter {
  readonly minIntervalMs: number;
  private nextAt = 0;
  private lastGrantAt = Number.NEGATIVE_INFINITY;

  constructor(requestsPerSecond: number) {
    this.minIntervalMs = 1000 / requestsPerSecond;
  }

  async wait(signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) throw new StopError();
    const now = performance.now();
    const startAt = Math.max(now, this.nextAt);
    this.nextAt = startAt + this.minIntervalMs;
    for (;;) {
      const current = performance.now();
      const earliest = Math.max(startAt, this.lastGrantAt + this.minIntervalMs);
      const remaining = earliest - current;
      if (remaining <= 0) {
        this.lastGrantAt = current;
        return;
      }
      await sleepAbortable(remaining, signal);
      if (signal?.aborted) throw new StopError();
    }
  }
}
