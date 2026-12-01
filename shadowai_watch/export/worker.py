# Copyright 2026 Thales
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from __future__ import annotations

import json
import logging
import ssl
import threading
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any

from shadowai_watch import __version__
from shadowai_watch.export.queue import ExportQueue

log = logging.getLogger(__name__)

_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    return scheme, (parts.hostname or "").lower(), port or _DEFAULT_PORTS.get(scheme)


class _StripAuthOnCrossOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Drop the bearer token when a redirect leaves the original origin.

    urllib's default handler copies every header added with add_header() onto
    the redirected request, so a redirect (or a spoofed one on plain HTTP)
    to another host, port or scheme, including an https -> http downgrade,
    would hand the token to that host.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _origin(req.full_url) != _origin(new.full_url):
            if new.has_header("Authorization"):
                log.warning(
                    "Redirect to a different origin; not forwarding the API key"
                )
            new.remove_header("Authorization")
        return new


class ExportWorker:
    def __init__(
        self,
        queue: ExportQueue,
        endpoint_url: str,
        api_key: str = "",
        ca_bundle: str | None = None,
        verify_tls: bool = True,
        batch_size: int = 50,
        batch_interval: float = 2.0,
        connect_timeout: float = 10.0,
        retry_max_interval: float = 60.0,
        heartbeat_url: str | None = None,
        heartbeat_interval: float = 30.0,
        host_id: str = "",
    ):
        self._queue = queue
        self._endpoint_url = endpoint_url
        self._api_key = api_key
        self._ca_bundle = ca_bundle
        self._verify_tls = verify_tls
        self._batch_size = batch_size
        self._batch_interval = batch_interval
        self._connect_timeout = connect_timeout
        self._retry_max_interval = retry_max_interval
        self._heartbeat_url = heartbeat_url
        self._heartbeat_interval = heartbeat_interval
        self._host_id = host_id

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._consecutive_failures = 0
        self._failed_events = 0
        self._sent_events = 0
        self._last_heartbeat = 0.0
        self._ssl_ctx: ssl.SSLContext | None = None
        self._opener: urllib.request.OpenerDirector | None = None

    def start(self):
        self._ssl_ctx = self._build_ssl_context()
        self._opener = self._build_opener(self._ssl_ctx)
        self._queue.load_spool()

        self._thread = threading.Thread(
            target=self._run,
            name="export-worker",
            daemon=True,
        )
        self._thread.start()
        log.info("Export worker started -> %s", self._endpoint_url)

    def stop(self, timeout: float = 5.0):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)

        spooled = self._queue.spool_remaining()
        if spooled:
            log.info("Spooled %d remaining events to disk on shutdown", spooled)

    def _run(self):
        while not self._stop.is_set():
            batch = self._queue.drain_batch(
                max_items=self._batch_size,
                timeout=self._batch_interval,
            )
            self._maybe_heartbeat()
            if not batch:
                continue

            if self._send_batch(batch):
                self._consecutive_failures = 0
                self._sent_events += len(batch)
            else:
                spooled = self._queue.spool_batch(batch)
                self._failed_events += len(batch) - spooled
                self._consecutive_failures += 1
                self._backoff()

    @property
    def sent_events(self) -> int:
        return self._sent_events

    @property
    def failed_events(self) -> int:
        return self._failed_events

    def _send_batch(self, batch: list[dict[str, Any]]) -> bool:
        body = json.dumps(
            {
                "batch_id": str(uuid.uuid4()),
                "batch_size": len(batch),
                "events": batch,
            },
            default=str,
        ).encode("utf-8")

        req = urllib.request.Request(
            self._endpoint_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": f"shadowai-watch/{__version__}",
            },
            method="POST",
        )
        if self._api_key:
            req.add_header("Authorization", f"Bearer {self._api_key}")

        try:
            resp = self._open(req)
            success = 200 <= resp.status < 300
            resp.close()
            if success:
                log.debug("Exported batch of %d events", len(batch))
            else:
                log.warning("Export got HTTP %d", resp.status)
            return success
        except Exception as e:
            log.warning("Export failed: %s", e)
            return False

    def _maybe_heartbeat(self):
        if not self._heartbeat_url or self._heartbeat_interval <= 0:
            return
        now = time.monotonic()
        if now - self._last_heartbeat < self._heartbeat_interval:
            return
        self._last_heartbeat = now
        self._send_heartbeat()

    def _send_heartbeat(self):
        body = json.dumps({"host_id": self._host_id}).encode("utf-8")
        req = urllib.request.Request(
            self._heartbeat_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": f"shadowai-watch/{__version__}",
            },
            method="POST",
        )
        if self._api_key:
            req.add_header("Authorization", f"Bearer {self._api_key}")

        try:
            resp = self._open(req)
            success = 200 <= resp.status < 300
            resp.close()
            if success:
                log.debug("Heartbeat sent")
            else:
                log.warning("Heartbeat got HTTP %d", resp.status)
        except Exception as e:
            log.warning("Heartbeat failed: %s", e)

    def _backoff(self):
        if self._consecutive_failures <= 1:
            return
        delay = min(
            2 ** (self._consecutive_failures - 2),
            self._retry_max_interval,
        )
        log.debug("Export backoff: %.1fs (failure #%d)", delay, self._consecutive_failures)
        self._stop.wait(delay)

    def _open(self, req: urllib.request.Request):
        if self._opener is None:
            self._ssl_ctx = self._ssl_ctx or self._build_ssl_context()
            self._opener = self._build_opener(self._ssl_ctx)
        return self._opener.open(req, timeout=self._connect_timeout)

    @staticmethod
    def _build_opener(ctx: ssl.SSLContext) -> urllib.request.OpenerDirector:
        # Same handler chain as urlopen(context=ctx), with the redirect handler
        # replaced by one that keeps the token on the original origin (S8).
        return urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            _StripAuthOnCrossOriginRedirect(),
        )

    def _build_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if self._ca_bundle:
            ctx.load_verify_locations(self._ca_bundle)
        if not self._verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            log.warning("TLS verification disabled for export endpoint")
        return ctx
