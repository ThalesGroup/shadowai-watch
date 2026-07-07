from __future__ import annotations

import hashlib
from collections import OrderedDict

from shadowai_watch.models import AuditEvent, EventType


class EventDeduplicator:
    def __init__(self, max_entries: int = 10_000):
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._max = max_entries

    def is_duplicate(self, event: AuditEvent) -> bool:
        fp = self._fingerprint(event)
        if fp in self._seen:
            return True
        self._seen[fp] = None
        if len(self._seen) > self._max:
            self._seen.popitem(last=False)
        return False

    def _fingerprint(self, event: AuditEvent) -> str:
        if event.event_type == EventType.COMMAND_EXECUTED:
            key = (
                event.event_type.value,
                event.data.get("process_pid"),
                tuple(event.data.get("process_cmdline", [])),
            )
        elif event.event_type in (EventType.FILE_MODIFIED, EventType.FILE_ACCESSED):
            key = (
                event.event_type.value,
                event.data.get("path"),
                event.data.get("operation"),
                event.data.get("process_pid"),
                event.timestamp[:19],  # round to second
            )
        elif event.event_type == EventType.NETWORK_CONNECTION:
            key = (
                event.event_type.value,
                event.agent_pid,
                event.data.get("remote_ip"),
                event.data.get("remote_port"),
            )
        elif event.event_type == EventType.AGENT_DISCOVERED:
            key = (
                event.event_type.value,
                event.agent_pid,
                event.agent_start_time,
            )
        else:
            key = (event.event_type.value, event.timestamp)

        raw = str(key).encode()
        return hashlib.sha256(raw).hexdigest()[:16]
