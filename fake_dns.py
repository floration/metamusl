"""A deliberately badly behaved DNS server, for test_dns.cpp to talk to.

Real networks lose packets, forge packets, cut answers short and hang. You can't wait for that to
happen by chance, so this server does it on request: the first part of the name being looked up
picks the behaviour. Looking up "servfail.test" gets an error, "slow.test" a slow answer, and so on.

Three addresses on this computer play three different servers:
    127.0.0.1  answers, as described in replies_for()
    127.0.0.2  has nothing listening, like a server that's switched off
    127.0.0.3  receives questions but never answers, like a server behind a broken firewall

Usage: python3 fake_dns.py PORT
"""
import collections
import socket
import struct
import sys
import threading
import time

PORT = int(sys.argv[1])

# Record types, as numbered by the DNS standard.
A, CNAME, AAAA = 1, 5, 28

# Error codes.
FORMAT_ERROR, SERVER_FAILURE, NO_SUCH_NAME = 1, 2, 3

# A compressed name meaning "the same name as in the question", which is always at byte 12.
SAME_NAME = b"\xc0\x0c"

times_asked = collections.Counter()


def wire_name(name):
    """Converts "a.test" to the format used in packets: 1 a 4 t e s t 0."""
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def record(name, record_type, data):
    internet, time_to_live = 1, 60
    return name + struct.pack(">HHIH", record_type, internet, time_to_live, len(data)) + data


def address(record_type, last_byte=1):
    """10.0.0.N or 2001:db8::N. Tests recognise addresses by their last byte."""
    if record_type == A:
        return bytes([10, 0, 0, last_byte])
    return bytes.fromhex("20010db8" + "00" * 11) + bytes([last_byte])


def build_reply(query_id, question, answers=(), error=0, truncated=False, include_question=True):
    flags = 0x8180 | error | (0x0200 if truncated else 0)
    header = struct.pack(">HHHHHH", query_id, flags, int(include_question), len(answers), 0, 0)
    return header + (question if include_question else b"") + b"".join(answers)


def replies_for(message, over_tcp):
    """Yields (seconds to wait, bytes to send) for each packet to send back."""

    # Take the question apart.
    query_id, _, _, _, _, additional_count = struct.unpack(">HHHHHH", message[:12])
    uses_edns = additional_count > 0
    position, labels = 12, []
    while message[position]:
        length = message[position]
        labels.append(message[position + 1:position + 1 + length].decode())
        position += 1 + length
    question = message[12:position + 5]
    record_type = struct.unpack(">H", message[position + 1:position + 3])[0]
    wants_ipv4 = record_type == A
    behaviour = labels[0]

    attempt = (".".join(labels), record_type, over_tcp)
    times_asked[attempt] += 1
    is_first_time = times_asked[attempt] == 1

    good_reply = build_reply(query_id, question, [record(SAME_NAME, record_type, address(record_type))])
    no_addresses = build_reply(query_id, question)
    server_failure = build_reply(query_id, question, error=SERVER_FAILURE)
    wrong_id = query_id ^ 1
    # Tests check that addresses ending in 66 are never accepted.
    forged = [record(SAME_NAME, record_type, address(record_type, 66))]

    # ---- Ordinary answers ----
    if behaviour == "ok":
        yield 0, good_reply
    elif behaviour == "slow":
        yield 0.3, good_reply
    elif behaviour == "nx":
        yield 0, build_reply(query_id, question, error=NO_SUCH_NAME)
    elif behaviour == "nodata":
        yield 0, no_addresses
    elif behaviour == "v4only":
        yield 0, good_reply if wants_ipv4 else no_addresses

    # ---- Lost packets and errors ----
    elif behaviour == "drop1":  # ignores the first attempt
        if not is_first_time:
            yield 0, good_reply
    elif behaviour == "silent":
        pass
    elif behaviour == "servfail":
        yield 0, server_failure
    elif behaviour == "v6hang":
        if wants_ipv4:
            yield 0, good_reply
    elif behaviour == "v6fail":
        yield 0, good_reply if wants_ipv4 else server_failure
    elif behaviour == "noedns":  # an old server that doesn't understand EDNS
        if uses_edns:
            yield 0, build_reply(query_id, question, error=FORMAT_ERROR, include_question=False)
        else:
            yield 0, good_reply

    # ---- Attacks ----
    elif behaviour == "spoof":  # forgeries arrive before the real answer
        yield 0, build_reply(wrong_id, question, forged)
        yield 0, build_reply(query_id, wire_name("evil.test") + question[-4:], forged)
        yield 0, b"\xff" * 5
        yield 0, good_reply
    elif behaviour == "unrelated":  # the right question, but with a record for some other name
        yield 0, build_reply(query_id, question, [
            record(wire_name("evil.test"), record_type, address(record_type, 66)),
            record(SAME_NAME, record_type, address(record_type)),
        ])
    elif behaviour == "flood":  # hundreds of useless packets, then the real answer
        for _ in range(400):
            yield 0, build_reply(wrong_id, question)
        yield 0, good_reply

    # ---- Aliases and malformed names ----
    elif behaviour == "cname":  # cname.test -> b.test -> c.test, deliberately in the wrong order
        yield 0, build_reply(query_id, question, [
            record(wire_name("c.test"), record_type, address(record_type)),
            record(wire_name("b.test"), CNAME, wire_name("c.test")),
            record(SAME_NAME, CNAME, wire_name("b.test")),
        ])
    elif behaviour == "cnameloop":  # two aliases that point at each other
        yield 0, build_reply(query_id, question, [
            record(SAME_NAME, CNAME, wire_name("b.test")),
            record(wire_name("b.test"), CNAME, SAME_NAME),
        ])
    elif behaviour == "ptrloop":  # a compressed name that points at itself
        own_position = 12 + len(question)
        yield 0, build_reply(query_id, question, [struct.pack(">H", 0xC000 | own_position) + b"\0" * 10])
    elif behaviour == "cutoff":  # ends in the middle of an address
        yield 0, good_reply[:-2]

    # ---- Answers that don't fit in UDP, so the client has to use TCP ----
    elif behaviour in ("tc", "tcdribble"):  # tcdribble sends its TCP reply in tiny pieces, see run_tcp()
        if over_tcp:
            yield 0, build_reply(query_id, question, [
                record(SAME_NAME, record_type, address(record_type, i)) for i in range(1, 12)
            ])
        else:
            yield 0, build_reply(query_id, question, truncated=True)
    elif behaviour in ("tcblocked", "tcbadlen", "tchang"):  # one address over UDP, then TCP goes wrong
        if not over_tcp:
            partial = [record(SAME_NAME, record_type, address(record_type, 7))]
            yield 0, build_reply(query_id, question, partial, truncated=True)
        elif behaviour == "tcbadlen":  # a message too short to be real
            yield 0, b"x"
        elif behaviour == "tchang":  # keeps the connection open but says nothing
            yield 9, b""
        # tcblocked just hangs up


def run_udp(ip, answers_questions):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((ip, PORT))

    def respond(message, client):
        for delay, reply in replies_for(message, over_tcp=False):
            time.sleep(delay)
            server.sendto(reply, client)

    while True:
        message, client = server.recvfrom(4096)
        if answers_questions:
            threading.Thread(target=respond, args=(message, client), daemon=True).start()


def run_tcp():
    def respond(connection):
        with connection:
            # Over TCP, every message is preceded by its length in two bytes.
            stream = connection.makefile("rb")
            length = struct.unpack(">H", stream.read(2))[0]
            message = stream.read(length)
            for delay, reply in replies_for(message, over_tcp=True):
                time.sleep(delay)
                data = struct.pack(">H", len(reply)) + reply
                if b"tcdribble" in message:
                    for i in range(0, len(data), 7):
                        connection.sendall(data[i:i + 7])
                        time.sleep(0.003)
                else:
                    connection.sendall(data)

    server = socket.create_server(("127.0.0.1", PORT))
    while True:
        connection, _ = server.accept()
        threading.Thread(target=respond, args=(connection,), daemon=True).start()


threading.Thread(target=run_udp, args=("127.0.0.1", True), daemon=True).start()
threading.Thread(target=run_udp, args=("127.0.0.3", False), daemon=True).start()
run_tcp()
