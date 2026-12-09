"""
gh_api.py - GitHub REST calls through the authenticated gh CLI (`gh api`).

The token is gh's own (gh auth login); it never passes through this code. Every call:
  * keeps a minimum interval per kind (config.GH_MIN_INTERVAL_SECONDS: code search
    10/min, other calls 5,000/h);
  * waits out rate-limit refusals (HTTP 403/429 with Retry-After, X-RateLimit-Remaining: 0
    and X-RateLimit-Reset, or a "rate limit" message);
  * retries network errors, gh failures without an HTTP reply and HTTP 5xx with exponential
    back-off (config.GH_MAX_ATTEMPTS), then raises GhError.
Other HTTP statuses (200, 404, 422, ...) are returned to the caller.
"""
import json
import subprocess
import time
from dataclasses import dataclass

import config


class GhError(RuntimeError):
    """A call that could not be completed after every retry."""


@dataclass
class Response:
    status: int
    headers: dict
    body: bytes

    def json(self):
        return json.loads(self.body.decode("utf-8"))


def parse_include_output(out):
    """Split `gh api -i` output into (status, headers, body). Returns None when the output
    holds no HTTP status line (gh failed before any reply). A redirect followed by gh can
    print several header blocks; the last one belongs to the body."""
    rest = out
    status = headers = None
    while rest.startswith(b"HTTP/"):
        sep = rest.find(b"\r\n\r\n")
        sep_len = 4
        alt = rest.find(b"\n\n")
        if sep < 0 or (0 <= alt < sep):
            sep, sep_len = alt, 2
        if sep < 0:
            head, rest = rest, b""
        else:
            head, rest = rest[:sep], rest[sep + sep_len:]
        lines = head.decode("iso-8859-1").splitlines()
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            return None
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
    if status is None:
        return None
    return status, headers, rest


def _default_run(args, timeout):
    p = subprocess.run(args, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


class GhApi:
    def __init__(self, gh=None, run=None, sleep=time.sleep, clock=time.time, log=print):
        if run is None:
            gh = gh or config.require_tool("gh", "GH_BIN")
            run = _default_run
        self.gh = gh or "gh"
        self._run = run
        self._sleep = sleep
        self._clock = clock
        self._log = log
        self._last = {}
        self.calls = 0

    def _pace(self, kind):
        gap = config.GH_MIN_INTERVAL_SECONDS[kind]
        last = self._last.get(kind)
        if last is not None:
            wait = gap - (self._clock() - last)
            if wait > 0:
                self._sleep(wait)
        self._last[kind] = self._clock()

    def _rate_limit_wait(self, status, headers, body):
        """Seconds to wait if this reply is a rate-limit refusal, else None."""
        got = self.rate_limit_reason(status, headers, body)
        return got[0] if got else None

    def rate_limit_reason(self, status, headers, body):
        """(seconds, what set them) for a rate-limit refusal, else None. "what" names the
        response header used (Retry-After, or X-RateLimit-Reset with the resource), or says that
        only the message said "rate limit"."""
        if status not in (403, 429):
            return None
        text = body[:2000].decode("utf-8", "replace").lower()
        res = headers.get("x-ratelimit-resource")
        res = f", resource {res}" if res else ""
        if headers.get("retry-after"):
            return int(headers["retry-after"]) + 2, f"HTTP {status} Retry-After: {headers['retry-after']}{res}"
        if headers.get("x-ratelimit-remaining") == "0" and headers.get("x-ratelimit-reset"):
            return (max(int(headers["x-ratelimit-reset"]) - int(self._clock()) + 5, 5),
                    f"HTTP {status} X-RateLimit-Remaining: 0, X-RateLimit-Reset: {headers['x-ratelimit-reset']}{res}")
        if "rate limit" in text:
            return (config.GH_SECONDARY_LIMIT_WAIT_SECONDS,
                    f"HTTP {status} message 'rate limit', no wait header{res} (fixed wait)")
        return None

    def get(self, path, params=None, accept=None, kind="core"):
        args = [self.gh, "api", "-i", "-X", "GET", path]
        for k, v in (params or {}).items():
            args += ["-f", f"{k}={v}"]
        if accept:
            args += ["-H", f"Accept: {accept}"]
        failures = waits = 0
        while True:
            self._pace(kind)
            self.calls += 1
            try:
                rc, out, err = self._run(args, config.GH_CALL_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                rc, out, err = -1, b"", b"timeout"
            parsed = parse_include_output(out or b"")
            if parsed is not None:
                status, headers, body = parsed
                got = self.rate_limit_reason(status, headers, body)
                if got is not None:
                    wait, why = got
                    waits += 1
                    if waits > config.GH_MAX_RATE_LIMIT_WAITS:
                        raise GhError(f"{path}: still rate limited after {waits - 1} waits")
                    self._log(f"[rate limit] {path}: waiting {wait}s ({why})")
                    self._sleep(wait)
                    continue
                if status < 500:
                    return Response(status, headers, body)
                problem = f"HTTP {status}"
            else:
                problem = f"no HTTP reply (gh exit {rc}: {(err or b'').decode('utf-8', 'replace').strip()[:200]})"
            failures += 1
            if failures >= config.GH_MAX_ATTEMPTS:
                raise GhError(f"{path}: {problem}; gave up after {failures} attempts")
            back = config.GH_RETRY_BACKOFF_SECONDS * 2 ** (failures - 1)
            self._log(f"[retry {failures}/{config.GH_MAX_ATTEMPTS - 1}] {path}: {problem}; waiting {back}s")
            self._sleep(back)
