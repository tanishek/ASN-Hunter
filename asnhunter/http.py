"""Thin requests wrapper (retries, timeout, user agent). Tests swap this out."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# requests' `timeout` does not cover DNS resolution (socket.getaddrinfo can hang for minutes),
# so every call also gets a hard wall-clock deadline via a worker thread.
_POOL = ThreadPoolExecutor(max_workers=32, thread_name_prefix="http")


class Http:
    def __init__(self, timeout: int = 25, user_agent: str = "asnhunter/1.0") -> None:
        self.timeout = timeout
        self.deadline = timeout + 10
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent
        retry = Retry(
            total=1,
            backoff_factor=1.0,
            status_forcelist=(500, 502, 503, 504),
            allowed_methods=frozenset({"GET", "POST"}),
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)

    def _call(self, method: str, url: str, kw: dict):
        kw.setdefault("timeout", self.timeout)
        fut = _POOL.submit(getattr(self.session, method), url, **kw)
        try:
            return fut.result(timeout=self.deadline)
        except FutureTimeout:
            fut.cancel()
            raise requests.Timeout(f"no response within {self.deadline}s (DNS/connect hang?) for {url}") from None

    def get(self, url: str, **kw):
        return self._call("get", url, kw)

    def post(self, url: str, **kw):
        return self._call("post", url, kw)
