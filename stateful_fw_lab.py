#!/usr/bin/env python3
"""
Toy Stateful Firewall Demo
Author: Michaelis
Description:
    A simple Python script to simulate how a stateful firewall
    tracks connections vs. a stateless ACL.
"""

import time
import logging

# Configure logging
logging.basicConfig(
    filename="fw.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

# Allowed inbound ports (like ACL rules)
ALLOWED_PORTS = {22, 80}   # SSH, HTTP

# Connection table: active sessions
connection_table = set()

def handle_packet(src_ip, dst_ip, dport, flag):
    """
    Process a packet:
    - SYN starts new connections
    - ACK belongs to existing connection
    - Others dropped if not tracked
    """
    session = (src_ip, dst_ip, dport)

    if flag == "SYN":  # new connection attempt
        if dport in ALLOWED_PORTS:
            connection_table.add(session)
            log(f"NEW connection allowed: {session}")
            return True
        else:
            log(f"NEW connection BLOCKED on port {dport} from {src_ip}")
            return False

    elif flag == "ACK":  # part of existing connection
        if session in connection_table:
            log(f"SESSION accepted: {session}")
            return True
        else:
            log(f"ACK with no session -> DROPPED: {session}")
            return False

    elif flag == "FIN":  # connection closing
        if session in connection_table:
            connection_table.remove(session)
            log(f"Connection closed: {session}")
            return True
        else:
            log(f"FIN with no session -> IGNORED: {session}")
            return False

    else:
        log(f"Unknown packet dropped: {session}")
        return False

def log(msg):
    """Helper to log and print to console"""
    print(msg)
    logging.info(msg)

# Demo traffic sequence
if __name__ == "__main__":
    traffic = [
        ("10.0.0.5", "192.168.1.10", 22, "SYN"),  # new SSH -> allowed
        ("10.0.0.5", "192.168.1.10", 22, "ACK"),  # session traffic
        ("10.0.0.8", "192.168.1.10", 23, "SYN"),  # new Telnet -> blocked
        ("10.0.0.5", "192.168.1.10", 22, "FIN"),  # close SSH session
        ("10.0.0.5", "192.168.1.10", 22, "ACK"),  # late ACK -> dropped
    ]

    for
