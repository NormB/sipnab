#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""Write the TLS captures beside this script.

Each is one SIP exchange, an INVITE and its 180, between `openssl s_client` and
`openssl s_server` on 127.0.0.1. The bytes pass through a relay in this script,
which writes them as a TCP connection from 192.0.2.1:40111 to 192.0.2.2:5061.
The frames are the handshake (0 to 2), the ClientHello (3), the server's flight
(4), the client's flight (5) and then the application data.

Run it from this directory with OpenSSL 3 on the PATH. It writes NAME.pcap and
NAME.keylog for each entry of CAPTURES. The server key is ../tls_rsa/key.pem.
"""
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time

KEY = "../tls_rsa/key.pem"
CAPTURES = {
    # Every record opens with the key log.
    "tls13_gcm": ["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"],
    # Two suites sipnab does not decrypt.
    "tls13_chacha20": ["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"],
    "tls12_rsa_cbc": ["-tls1_2", "-cipher", "AES128-SHA"],
    # RSA key exchange with Extended Master Secret, the OpenSSL 3 default.
    "tls12_rsa_ems": ["-tls1_2", "-cipher", "AES128-GCM-SHA256"],
    "tls12_rsa_ems_sha384": ["-tls1_2", "-cipher", "AES256-GCM-SHA384"],
}
CLIENT = (bytes([192, 0, 2, 1]), 40111)
SERVER = (bytes([192, 0, 2, 2]), 5061)


def sip(first_line, name, to_tag, contact):
    """One SIP message with no body, as the bytes a stack would send."""
    return (
        f"{first_line}\r\n"
        "Via: SIP/2.0/TLS 192.0.2.1:40111;branch=z9hG4bK-tls-1\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:alice@example.com>;tag=a1\r\n"
        f"To: <sip:bob@example.com>{to_tag}\r\n"
        f"Call-ID: {name}@example.com\r\n"
        "CSeq: 1 INVITE\r\n"
        f"Contact: <sip:{contact};transport=tls>\r\n"
        "Content-Length: 0\r\n\r\n"
    ).encode()


def free_port():
    """A TCP port nothing listens on now."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def pump(source, sink, from_client, chunks):
    """Copy one direction and note each read with its time."""
    while data := source.recv(65536):
        chunks.append((time.time(), from_client, data))
        sink.sendall(data)
    try:
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def checksum(data):
    """The Internet checksum of RFC 1071."""
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def frame(from_client, seq, ack, flags, payload=b""):
    """One Ethernet, IPv4 and TCP frame of the rewritten connection."""
    (src, sport), (dst, dport) = (CLIENT, SERVER) if from_client else (SERVER, CLIENT)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    total = 20 + len(tcp) + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\x02" + b"\0" * 5 + b"\x02" + b"\0" * 5 + b"\x08\x00" + ip + tcp + payload


def write_pcap(path, chunks):
    """Write the noted reads as a TCP connection."""
    start = chunks[0][0]
    seq = {True: 1000, False: 5000}
    packets = [
        (start - 0.003, frame(True, seq[True], 0, 0x02)),
        (start - 0.002, frame(False, seq[False], seq[True] + 1, 0x12)),
        (start - 0.001, frame(True, seq[True] + 1, seq[False] + 1, 0x10)),
    ]
    seq = {way: number + 1 for way, number in seq.items()}
    for when, way, data in chunks:
        for at in range(0, len(data), 1400):
            part = data[at : at + 1400]
            packets.append((when, frame(way, seq[way], seq[not way], 0x18, part)))
            seq[way] += len(part)
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for when, data in packets:
            out.write(struct.pack("<IIII", int(when), int(when % 1 * 1e6), len(data), len(data)))
            out.write(data)


def record(name, options, certificate):
    """Run one exchange and write its capture and key log."""
    server_port = free_port()
    server = subprocess.Popen(
        ["openssl", "s_server", "-accept", f"127.0.0.1:{server_port}", "-quiet",
         "-naccept", "1", "-cert", certificate, "-key", KEY, *options],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    listener = socket.create_server(("127.0.0.1", 0))
    keylog = f"{name}.keylog"
    if os.path.exists(keylog):
        os.remove(keylog)
    client = subprocess.Popen(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{listener.getsockname()[1]}",
         "-quiet", "-keylogfile", keylog, *options],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    near, _ = listener.accept()
    far = socket.create_connection(("127.0.0.1", server_port))
    chunks = []
    threads = [
        threading.Thread(target=pump, args=(near, far, True, chunks)),
        threading.Thread(target=pump, args=(far, near, False, chunks)),
    ]
    for thread in threads:
        thread.start()
    time.sleep(0.5)
    client.stdin.write(sip("INVITE sip:bob@example.com SIP/2.0", name, "", "alice@192.0.2.1:40111"))
    client.stdin.flush()
    time.sleep(0.2)
    server.stdin.write(sip("SIP/2.0 180 Ringing", name, ";tag=b1", "bob@192.0.2.2:5061"))
    server.stdin.flush()
    time.sleep(0.2)
    client.stdin.close()
    client.terminate()
    for thread in threads:
        thread.join(10)
    server.terminate()
    chunks.sort(key=lambda chunk: chunk[0])
    write_pcap(f"{name}.pcap", chunks)


def main():
    """Write every capture."""
    with tempfile.TemporaryDirectory() as scratch:
        certificate = os.path.join(scratch, "cert.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-key", KEY, "-days", "1",
             "-subj", "/CN=sip.example.com", "-out", certificate], check=True)
        for name, options in CAPTURES.items():
            record(name, options, certificate)


if __name__ == "__main__":
    main()
