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

import socket
import struct
from dataclasses import dataclass

from shadowai_watch.models import ConnectionInfo

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def parse_ipv4_address(hex_str: str) -> tuple[str, int]:
    ip_hex, port_hex = hex_str.split(":")
    ip_int = int(ip_hex, 16)
    ip_bytes = struct.pack("<I", ip_int)
    ip_str = socket.inet_ntoa(ip_bytes)
    port = int(port_hex, 16)
    return ip_str, port


def parse_ipv6_address(hex_str: str) -> tuple[str, int]:
    ip_hex, port_hex = hex_str.split(":")
    ip_bytes = b""
    for i in range(0, 32, 8):
        word = int(ip_hex[i : i + 8], 16)
        ip_bytes += struct.pack("<I", word)
    ip_str = socket.inet_ntop(socket.AF_INET6, ip_bytes)
    port = int(port_hex, 16)
    return ip_str, port


def parse_proc_net_tcp(path: str = "/proc/net/tcp") -> list[ConnectionInfo]:
    is_v6 = "tcp6" in path
    parse_addr = parse_ipv6_address if is_v6 else parse_ipv4_address
    connections = []

    try:
        with open(path) as f:
            lines = f.readlines()
    except (FileNotFoundError, PermissionError):
        return connections

    for line in lines[1:]:  # skip header
        parts = line.split()
        if len(parts) < 10:
            continue

        local_ip, local_port = parse_addr(parts[1])
        remote_ip, remote_port = parse_addr(parts[2])
        state = TCP_STATES.get(parts[3], parts[3])
        uid = int(parts[7])
        inode = int(parts[9])

        connections.append(
            ConnectionInfo(
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                inode=inode,
                uid=uid,
                state=state,
            )
        )

    return connections


def get_all_connections() -> list[ConnectionInfo]:
    conns = parse_proc_net_tcp("/proc/net/tcp")
    conns.extend(parse_proc_net_tcp("/proc/net/tcp6"))
    return conns
