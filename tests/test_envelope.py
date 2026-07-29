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

from shadowai_watch.export.envelope import EnvelopeBuilder
from shadowai_watch.export.host_info import HostInfo
from shadowai_watch.models import AuditEvent, EventType


def _host() -> HostInfo:
    return HostInfo(host_id="test-host-id", boot_id="test-boot-id", hostname="test-host")


def _event(**kwargs) -> AuditEvent:
    defaults = {
        "timestamp": "2026-05-03T14:00:00.000+00:00",
        "event_type": EventType.COMMAND_EXECUTED,
        "agent_pid": 100,
        "agent_start_time": 5000,
        "data": {"process_pid": 101, "process_cmdline": ["ls"]},
    }
    defaults.update(kwargs)
    return AuditEvent(**defaults)


class TestEnvelopeBuilder:
    def test_basic_structure(self):
        builder = EnvelopeBuilder(_host(), session_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        envelope = builder.wrap(_event())

        assert envelope["schema_version"] == "1.0"
        assert envelope["seq"] == 0
        assert envelope["session_id"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        assert "agent_session_id" in envelope
        assert envelope["host"]["host_id"] == "test-host-id"
        assert envelope["host"]["boot_id"] == "test-boot-id"
        assert envelope["host"]["hostname"] == "test-host"
        from shadowai_watch import __version__
        assert envelope["host"]["agent_scope_version"] == __version__

    def test_event_fields_preserved(self):
        builder = EnvelopeBuilder(_host())
        envelope = builder.wrap(_event())
        event = envelope["event"]

        assert event["timestamp"] == "2026-05-03T14:00:00.000+00:00"
        assert event["event_type"] == "command_executed"
        assert event["agent_pid"] == 100
        assert event["agent_start_time"] == 5000
        assert event["process_pid"] == 101
        assert event["process_cmdline"] == ["ls"]

    def test_seq_increments(self):
        builder = EnvelopeBuilder(_host())
        e1 = builder.wrap(_event())
        e2 = builder.wrap(_event())
        e3 = builder.wrap(_event())

        assert e1["seq"] == 0
        assert e2["seq"] == 1
        assert e3["seq"] == 2

    def test_agent_session_id_deterministic(self):
        builder = EnvelopeBuilder(_host(), session_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        e1 = builder.wrap(_event(agent_pid=100, agent_start_time=5000))
        e2 = builder.wrap(_event(agent_pid=100, agent_start_time=5000))

        assert e1["agent_session_id"] == e2["agent_session_id"]

    def test_different_agents_different_session_id(self):
        builder = EnvelopeBuilder(_host(), session_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        e1 = builder.wrap(_event(agent_pid=100, agent_start_time=5000))
        e2 = builder.wrap(_event(agent_pid=200, agent_start_time=6000))

        assert e1["agent_session_id"] != e2["agent_session_id"]

    def test_all_event_types(self):
        builder = EnvelopeBuilder(_host())
        for et in EventType:
            event = _event(event_type=et)
            envelope = builder.wrap(event)
            assert envelope["event"]["event_type"] == et.value
