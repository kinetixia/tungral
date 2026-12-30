# SPDX-License-Identifier: MPL-2.0
"""Server and probes for firewall.sh. Exit status 0 means that an answer arrived."""

import socket
import struct
import subprocess
import sys
import threading
import time

TIMEOUT = 0.6


def family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def serve(address):
    def udp(sock):
        while True:
            data, peer = sock.recvfrom(64)
            sock.sendto(data, peer)

    def echo(conn):
        with conn:
            try:
                while data := conn.recv(64):
                    conn.sendall(data)
            except ConnectionError:
                pass

    def tcp(sock):
        while True:
            threading.Thread(target=echo, args=(sock.accept()[0],), daemon=True).start()

    for kind, ports, loop in (
        (socket.SOCK_DGRAM, (53, 123, 443), udp),
        (socket.SOCK_STREAM, (53, 80, 443, 853), tcp),
    ):
        for port in ports:
            sock = socket.socket(family(address), kind)
            sock.bind((address, port))
            if kind == socket.SOCK_STREAM:
                sock.listen()
            threading.Thread(target=loop, args=(sock,), daemon=True).start()
    threading.Event().wait()


def local():
    """Answer DNS and DHCP requests on the host itself."""

    def udp(sock):
        while True:
            data, peer = sock.recvfrom(64)
            sock.sendto(data, peer)

    def tcp(sock):
        while True:
            conn = sock.accept()[0]
            with conn:
                conn.sendall(conn.recv(64))

    for kind, port, loop in (
        (socket.SOCK_DGRAM, 53, udp),
        (socket.SOCK_DGRAM, 67, udp),
        (socket.SOCK_STREAM, 53, tcp),
    ):
        sock = socket.socket(socket.AF_INET, kind)
        sock.bind(("0.0.0.0", port))
        if kind == socket.SOCK_STREAM:
            sock.listen()
        threading.Thread(target=loop, args=(sock,), daemon=True).start()
    threading.Event().wait()


def exchange(sock):
    sock.send(b"ping")
    return sock.recv(16) == b"ping"


def probe(proto, address, port, source=None):
    kind = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
    with socket.socket(family(address), kind) as sock:
        sock.settimeout(TIMEOUT)
        if source:
            sock.bind(("", int(source)))
        sock.connect((address, int(port)))
        return exchange(sock)


def held(address, port, command, prefix):
    """Open a connection, run a command on the host, then use the same connection."""
    with socket.create_connection((address, int(port)), TIMEOUT) as sock:
        if not exchange(sock):
            return False
        subprocess.run(prefix.split() + command.split(), check=True)
        try:
            exchange(sock)
        except TimeoutError:
            return True
    return False


def mld_query(interface):
    """Send an MLDv1 general query."""
    deadline = time.monotonic() + 5
    while True:
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as sock:
                index = socket.if_nametoindex(interface)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
                query = struct.pack("!BBHHH16x", 130, 0, 0, 100, 0)
                sock.sendto(query, ("ff02::1", 0, 0, index))
                return True
        except OSError:
            # The link-local address is still tentative.
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def advertise(interface, prefix):
    """Send one router advertisement that offers an address prefix and no default route."""
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as sock:
        index = socket.if_nametoindex(interface)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        header = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0)
        option = struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 3600, 1800, 0)
        sock.sendto(header + option + socket.inet_pton(socket.AF_INET6, prefix), ("ff02::1", 0, 0, index))
    return True


def mld_join(interface, group):
    time.sleep(2)
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        request = socket.inet_pton(socket.AF_INET6, group)
        request += struct.pack("@I", socket.if_nametoindex(interface))
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, request)
        time.sleep(1.5)
    return True


if __name__ == "__main__":
    action, *args = sys.argv[1:]
    try:
        ok = {"serve": serve, "local": local, "probe": probe, "held": held, "advertise": advertise, "mld-query": mld_query, "mld-join": mld_join}[action](*args)
    except (TimeoutError, ConnectionError):
        ok = False
    sys.exit(0 if ok else 1)
