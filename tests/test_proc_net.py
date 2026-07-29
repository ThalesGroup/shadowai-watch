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

import pytest
from shadowai_watch.util.proc_net import (
    parse_ipv4_address,
    parse_ipv6_address,
    parse_proc_net_tcp,
)


class TestParseIpv4Address:
    def test_localhost(self):
        ip, port = parse_ipv4_address("0100007F:0050")
        assert ip == "127.0.0.1"
        assert port == 80

    def test_any_address(self):
        ip, port = parse_ipv4_address("00000000:01BB")
        assert ip == "0.0.0.0"
        assert port == 443

    def test_real_address(self):
        # 192.168.1.1 in little-endian hex = 0101A8C0
        ip, port = parse_ipv4_address("0101A8C0:1F90")
        assert ip == "192.168.1.1"
        assert port == 8080

    def test_high_port(self):
        ip, port = parse_ipv4_address("0100007F:FFFF")
        assert port == 65535


class TestParseIpv6Address:
    def test_loopback(self):
        ip, port = parse_ipv6_address("00000000000000000000000001000000:0050")
        assert ip == "::1"
        assert port == 80

    def test_all_zeros(self):
        ip, port = parse_ipv6_address("00000000000000000000000000000000:01BB")
        assert ip == "::"
        assert port == 443


class TestParseProcNetTcp:
    def test_reads_without_error(self):
        # Should not raise even if /proc/net/tcp exists
        connections = parse_proc_net_tcp("/proc/net/tcp")
        assert isinstance(connections, list)
        for conn in connections:
            assert conn.local_ip
            assert conn.inode >= 0

    def test_nonexistent_file(self):
        connections = parse_proc_net_tcp("/proc/net/nonexistent")
        assert connections == []
