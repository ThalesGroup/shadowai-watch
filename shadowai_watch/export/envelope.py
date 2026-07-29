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

import threading
import uuid
from typing import Any

from shadowai_watch import __version__
from shadowai_watch.export.host_info import HostInfo
from shadowai_watch.models import AuditEvent


class EnvelopeBuilder:
    def __init__(self, host_info: HostInfo, session_id: str | None = None):
        self._host = host_info
        self._session_id = session_id or str(uuid.uuid4())
        self._seq = 0
        self._seq_lock = threading.Lock()
        self._namespace = uuid.UUID(self._session_id) if _is_valid_uuid(self._session_id) else uuid.NAMESPACE_DNS

    def wrap(self, event: AuditEvent) -> dict[str, Any]:
        with self._seq_lock:
            seq = self._seq
            self._seq += 1

        agent_key = f"{event.agent_pid}:{event.agent_start_time}"
        agent_session_id = str(uuid.uuid5(self._namespace, agent_key))

        event_dict = {
            "timestamp": event.timestamp,
            "event_type": event.event_type.value,
            "agent_pid": event.agent_pid,
            "agent_start_time": event.agent_start_time,
        }
        event_dict.update(event.data)

        return {
            "schema_version": "1.0",
            "seq": seq,
            "host": {
                "host_id": self._host.host_id,
                "boot_id": self._host.boot_id,
                "hostname": self._host.hostname,
                "agent_scope_version": __version__,
            },
            "session_id": self._session_id,
            "agent_session_id": agent_session_id,
            "event": event_dict,
        }

    @property
    def session_id(self) -> str:
        return self._session_id


def _is_valid_uuid(s: str) -> bool:
    try:
        uuid.UUID(s)
        return True
    except (ValueError, AttributeError):
        return False
