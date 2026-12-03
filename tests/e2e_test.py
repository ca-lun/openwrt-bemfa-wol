#!/usr/bin/env python3
"""
Local end-to-end test suite for bemfa-wol.
All mock servers bind strictly to 127.0.0.1.
"""

import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BIN = os.path.join(REPO_ROOT, "bemfa-wol", "src", "bemfa-wol")
TEST_UID = "0123456789abcdef0123456789abcdef"
TEST_MAC = "AA:BB:CC:DD:EE:FF"
EXPECTED_MAGIC = b"\xff" * 6 + bytes.fromhex("AABBCCDDEEFF") * 16


def encode_rem_len(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            break
    return bytes(out)


def read_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf.extend(chunk)
    return bytes(buf)


def read_mqtt_packet(sock):
    hdr = read_exact(sock, 1)[0]
    mult = 1
    rem_len = 0
    while True:
        b = read_exact(sock, 1)[0]
        rem_len += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            break
        mult *= 128
    body = read_exact(sock, rem_len) if rem_len > 0 else b""
    return (hdr >> 4) & 0x0F, hdr & 0x0F, body


def build_mqtt_publish(topic: str, payload: str, qos: int = 0, pkt_id: int = 1) -> bytes:
    tbytes = topic.encode()
    pbytes = payload.encode()
    body = struct.pack("!H", len(tbytes)) + tbytes
    if qos > 0:
        body += struct.pack("!H", pkt_id)
    body += pbytes
    hdr = 0x30 | ((qos & 0x03) << 1)
    return bytes([hdr]) + encode_rem_len(len(body)) + body


class UdpCapture:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self.packets = []
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop:
            try:
                data, _ = self.sock.recvfrom(2048)
                self.packets.append(data)
            except socket.timeout:
                continue
            except OSError:
                break

    def wait_packets(self, count: int, timeout: float = 5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if len(self.packets) >= count:
                return True
            time.sleep(0.05)
        return len(self.packets) >= count

    def close(self):
        self._stop = True
        self.sock.close()
        self._thread.join(timeout=1.0)


class MockMqttBroker:
    def __init__(self, ssl_ctx=None):
        self.ssl_ctx = ssl_ctx
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self.srv.settimeout(0.2)

        self.client_id = None
        self.subscriptions = []
        self.published = []
        self.pings = 0
        self.pubacks = []
        self.conn = None
        self.lock = threading.Lock()
        self.ready = threading.Event()
        self._stop = False
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self):
        while not self._stop:
            try:
                raw, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn = self.ssl_ctx.wrap_socket(raw, server_side=True) if self.ssl_ctx else raw
                conn.settimeout(0.5)
                with self.lock:
                    self.conn = conn
                self._handle_client(conn)
            except Exception:
                try:
                    raw.close()
                except Exception:
                    pass

    def _handle_client(self, conn):
        try:
            while not self._stop:
                try:
                    ptype, flags, body = read_mqtt_packet(conn)
                except socket.timeout:
                    continue
                except EOFError:
                    break

                if ptype == 1:  # CONNECT
                    # protocol name (2 + 4) + level (1) + flags (1) + keepalive (2) = 10
                    cid_len = struct.unpack("!H", body[10:12])[0]
                    self.client_id = body[12:12 + cid_len].decode()
                    conn.sendall(b"\x20\x02\x00\x00")  # CONNACK OK
                elif ptype == 8:  # SUBSCRIBE
                    pid = struct.unpack("!H", body[0:2])[0]
                    pos = 2
                    topics = []
                    while pos < len(body):
                        tlen = struct.unpack("!H", body[pos:pos + 2])[0]
                        pos += 2
                        topics.append(body[pos:pos + tlen].decode())
                        pos += tlen + 1  # skip QoS byte
                    self.subscriptions.extend(topics)
                    suback = b"\x90" + encode_rem_len(2 + len(topics)) + struct.pack("!H", pid) + (b"\x00" * len(topics))
                    conn.sendall(suback)
                    self.ready.set()
                elif ptype == 3:  # PUBLISH
                    tlen = struct.unpack("!H", body[0:2])[0]
                    topic = body[2:2 + tlen].decode()
                    msg = body[2 + tlen:].decode()
                    self.published.append((topic, msg))
                elif ptype == 4:  # PUBACK
                    pid = struct.unpack("!H", body[0:2])[0]
                    self.pubacks.append(pid)
                elif ptype == 12:  # PINGREQ
                    self.pings += 1
                    conn.sendall(b"\xd0\x00")
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def send_publish(self, topic: str, payload: str, qos: int = 0, pkt_id: int = 7):
        with self.lock:
            assert self.conn is not None
            self.conn.sendall(build_mqtt_publish(topic, payload, qos=qos, pkt_id=pkt_id))

    def close(self):
        self._stop = True
        with self.lock:
            if self.conn:
                try:
                    self.conn.close()
                except Exception:
                    pass
        self.srv.close()
        self._thread.join(timeout=1.0)


class MockBemfaTcpServer:
    def __init__(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self.srv.settimeout(0.2)
        self.lines = []
        self.conn = None
        self.lock = threading.Lock()
        self.subscribed = threading.Event()
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while not self._stop:
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(0.3)
            with self.lock:
                self.conn = conn
            buf = b""
            while not self._stop:
                try:
                    data = conn.recv(2048)
                    if not data:
                        break
                    buf += data
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        text = line.decode(errors="replace").strip()
                        if not text:
                            continue
                        self.lines.append(text)
                        if text.startswith("cmd=1&"):
                            conn.sendall(b"cmd=1&res=1\r\n")
                            self.subscribed.set()
                        elif text == "ping":
                            conn.sendall(b"cmd=0&res=1\r\n")
                        elif text.startswith("cmd=2&"):
                            conn.sendall(b"cmd=2&res=1\r\n")
                except socket.timeout:
                    continue
                except OSError:
                    break
            conn.close()

    def push_msg(self, topic: str, msg: str):
        with self.lock:
            assert self.conn is not None
            self.conn.sendall(f"cmd=2&uid={TEST_UID}&topic={topic}&msg={msg}\r\n".encode())

    def close(self):
        self._stop = True
        with self.lock:
            if self.conn:
                try:
                    self.conn.close()
                except Exception:
                    pass
        self.srv.close()
        self._thread.join(timeout=1.0)


def generate_test_certs(tmpdir: str):
    key = os.path.join(tmpdir, "srv.key")
    cert = os.path.join(tmpdir, "srv.crt")
    ext = os.path.join(tmpdir, "ext.cnf")
    with open(ext, "w") as f:
        f.write("subjectAltName=IP:127.0.0.1\n")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "1",
            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def read_status(path: str):
    with open(path) as f:
        return json.load(f)


def wait_for(predicate, timeout=6.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def test_static_files():
    print("[TEST] Static validation (JSON + init script syntax)...")
    for rel in [
        "luci-app-bemfa-wol/root/usr/share/luci/menu.d/luci-app-bemfa-wol.json",
        "luci-app-bemfa-wol/root/usr/share/rpcd/acl.d/luci-app-bemfa-wol.json",
    ]:
        with open(os.path.join(REPO_ROOT, rel)) as f:
            json.load(f)
    subprocess.run(
        ["sh", "-n", os.path.join(REPO_ROOT, "bemfa-wol/files/bemfa-wol.init")],
        check=True,
    )
    print("  PASS")


def test_cli_oneshot_wake():
    print("[TEST] CLI one-shot --wake mode...")
    cap = UdpCapture()
    try:
        res = subprocess.run(
            [BIN, "--wake", "-m", TEST_MAC, "-b", "127.0.0.1", "-p", str(cap.port), "-r", "2", "--no-l2"],
            capture_output=True, text=True, check=True,
        )
        assert "OK" in res.stdout, res.stdout
        assert cap.wait_packets(2), f"Expected 2 WOL packets, got {len(cap.packets)}"
        assert all(p == EXPECTED_MAGIC for p in cap.packets), "Magic packet payload mismatch"
    finally:
        cap.close()
    print("  PASS")


def test_mqtt_tls_grace_and_off_cmd():
    print("[TEST] MQTT over TLS (9503 mode) + WOL + grace period + offline /up + off_cmd...")
    tmpdir = tempfile.mkdtemp(prefix="bemfa_wol_tls_")
    cap = UdpCapture()
    cert, key = generate_test_certs(tmpdir)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=cert, keyfile=key)
    broker = MockMqttBroker(ssl_ctx=ssl_ctx)
    proc = None
    try:
        status_file = os.path.join(tmpdir, "status.json")
        ctrl_sock = os.path.join(tmpdir, "ctrl.sock")
        off_marker = os.path.join(tmpdir, "off_ran")
        conf_path = os.path.join(tmpdir, "test.conf")

        # Note: probe_mode=tcp against a closed/non-listening unreachable? On 127.0.0.1 closed port gives RST (online),
        # so use TEST-NET-1 unreachable IP or ICMP/none? Use 192.0.2.1 (RFC 5737 blackhole) with tcp probe_mode -> times out (offline)!
        with open(conf_path, "w") as f:
            f.write(f"""[global]
enabled=1
protocol=mqtt_tls
host=127.0.0.1
port={broker.port}
uid={TEST_UID}
tls_insecure=0
ca_file={cert}
heartbeat_interval=5
status_file={status_file}
ctrl_sock={ctrl_sock}

[device:pc1]
name=MainPC
enabled=1
mac={TEST_MAC}
iface=lo
broadcast=127.0.0.1
wol_port={cap.port}
repeat=3
send_l2=0
cooldown=1
topic=mypc006
wake_msg=on
off_msg=off
off_cmd=touch {off_marker}
status_check=1
sync_status=1
ip=192.0.2.1
probe_mode=tcp
probe_port=9
probe_interval=1
grace_period=2
offline_threshold=2

[device:pc_default_grace]
name=DefaultGracePC
enabled=1
mac={TEST_MAC}
iface=lo
broadcast=127.0.0.1
wol_port={cap.port}
repeat=1
send_l2=0
cooldown=0
topic=
status_check=1
sync_status=0
ip=192.0.2.1
probe_mode=tcp
probe_port=9
probe_interval=5
""")

        proc = subprocess.Popen([BIN, "-c", conf_path, "-f"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert broker.ready.wait(timeout=5.0), "Client did not complete TLS MQTT subscribe"
        assert broker.client_id == TEST_UID, f"UID mismatch: {broker.client_id}"
        assert "mypc006" in broker.subscriptions, broker.subscriptions

        # Push wake via QoS 1 to also verify PUBACK handling
        broker.send_publish("mypc006", "on", qos=1, pkt_id=42)
        assert cap.wait_packets(3, timeout=4.0), f"Expected 3 WOL packets, got {len(cap.packets)}"
        assert all(p == EXPECTED_MAGIC for p in cap.packets[:3])
        assert wait_for(lambda: 42 in broker.pubacks, timeout=3.0), "Missing MQTT PUBACK for QoS 1"

        # Immediately check status.json -> device must be in 'waking' grace state & NOT yet published off
        assert wait_for(lambda: read_status(status_file)["devices"][0]["state"] == "waking", timeout=2.0)
        assert ("mypc006/up", "off") not in broker.published, "Should NOT publish off during boot grace period"

        # Wait for 2s grace period to expire -> must transition to offline and publish off to mypc006/up
        assert wait_for(lambda: ("mypc006/up", "off") in broker.published, timeout=6.0), f"Published: {broker.published}"
        assert read_status(status_file)["devices"][0]["state"] == "offline"

        # Verify default grace_period == 180s on pc_default_grace via --ctrl-wake
        rc = subprocess.run([BIN, "--ctrl-wake", "pc_default_grace", "-s", ctrl_sock], capture_output=True, text=True, check=True)
        assert "OK" in rc.stdout
        assert wait_for(lambda: read_status(status_file)["devices"][1]["state"] == "waking", timeout=2.0)
        rem = read_status(status_file)["devices"][1]["grace_remaining"]
        assert 170 <= rem <= 180, f"Expected default grace_period ~180s, got {rem}s"

        # Test off_cmd execution on 'off' message
        broker.send_publish("mypc006", "off", qos=0)
        assert wait_for(lambda: os.path.exists(off_marker), timeout=3.0), "off_cmd did not execute"

        # Verify heartbeat PINGREQ sent within 6s
        assert wait_for(lambda: broker.pings >= 1, timeout=7.0), "No MQTT PINGREQ heartbeat received"
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=5)
        broker.close()
        cap.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
    print("  PASS")


def test_mqtt_plain_online_sync_and_wake_while_online():
    print("[TEST] MQTT plain (9501 mode) + TCP probe ONLINE sync + wake while already online...")
    tmpdir = tempfile.mkdtemp(prefix="bemfa_wol_plain_")
    cap = UdpCapture()
    broker = MockMqttBroker(ssl_ctx=None)

    # Dummy TCP listener simulating an online PC
    pc_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    pc_srv.bind(("127.0.0.1", 0))
    pc_srv.listen(5)
    pc_port = pc_srv.getsockname()[1]

    proc = None
    try:
        status_file = os.path.join(tmpdir, "status.json")
        ctrl_sock = os.path.join(tmpdir, "ctrl.sock")
        conf_path = os.path.join(tmpdir, "test.conf")

        with open(conf_path, "w") as f:
            f.write(f"""[global]
enabled=1
protocol=mqtt
host=127.0.0.1
port={broker.port}
uid={TEST_UID}
heartbeat_interval=10
status_file={status_file}
ctrl_sock={ctrl_sock}

[device:pc_online]
name=OnlinePC
enabled=1
mac={TEST_MAC}
iface=lo
broadcast=127.0.0.1
wol_port={cap.port}
repeat=2
send_l2=0
cooldown=0
topic=online006
status_check=1
sync_status=1
ip=127.0.0.1
probe_mode=tcp
probe_port={pc_port}
probe_interval=1
""")

        proc = subprocess.Popen([BIN, "-c", conf_path, "-f"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert broker.ready.wait(timeout=5.0)
        assert wait_for(lambda: ("online006/up", "on") in broker.published, timeout=5.0), f"Published: {broker.published}"
        assert read_status(status_file)["devices"][0]["state"] == "online"

        # Receiving 'on' while already online MUST still send WOL (sleep/S0ix wake compatibility)
        broker.send_publish("online006", "on", qos=0)
        assert cap.wait_packets(2, timeout=3.0), "Did not send WOL when device already online"
        assert all(p == EXPECTED_MAGIC for p in cap.packets[:2])
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=5)
        pc_srv.close()
        broker.close()
        cap.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
    print("  PASS")


def test_bemfa_tcp_protocol():
    print("[TEST] Bemfa TCP protocol (8344 mode) + subscribe + WOL + /up sync + ping...")
    tmpdir = tempfile.mkdtemp(prefix="bemfa_wol_tcp_")
    cap = UdpCapture()
    tcp_srv = MockBemfaTcpServer()

    pc_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    pc_srv.bind(("127.0.0.1", 0))
    pc_srv.listen(5)
    pc_port = pc_srv.getsockname()[1]

    proc = None
    try:
        status_file = os.path.join(tmpdir, "status.json")
        ctrl_sock = os.path.join(tmpdir, "ctrl.sock")
        conf_path = os.path.join(tmpdir, "test.conf")

        with open(conf_path, "w") as f:
            f.write(f"""[global]
enabled=1
protocol=tcp
host=127.0.0.1
port={tcp_srv.port}
uid={TEST_UID}
heartbeat_interval=5
status_file={status_file}
ctrl_sock={ctrl_sock}

[device:tcppc]
name=TcpPC
enabled=1
mac={TEST_MAC}
iface=lo
broadcast=127.0.0.1
wol_port={cap.port}
repeat=2
send_l2=0
cooldown=0
topic=tcppc006
status_check=1
sync_status=1
ip=127.0.0.1
probe_mode=tcp
probe_port={pc_port}
probe_interval=1
""")

        proc = subprocess.Popen([BIN, "-c", conf_path, "-f"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert tcp_srv.subscribed.wait(timeout=5.0), f"TCP subscribe not received: {tcp_srv.lines}"
        assert f"cmd=1&uid={TEST_UID}&topic=tcppc006" in tcp_srv.lines

        # Verify /up online report via TCP cmd=2
        assert wait_for(
            lambda: f"cmd=2&uid={TEST_UID}&topic=tcppc006/up&msg=on" in tcp_srv.lines,
            timeout=5.0,
        ), f"TCP lines: {tcp_srv.lines}"

        # Push TCP wake message
        tcp_srv.push_msg("tcppc006", "on")
        assert cap.wait_packets(2, timeout=3.0)
        assert all(p == EXPECTED_MAGIC for p in cap.packets[:2])

        # Verify TCP ping heartbeat
        assert wait_for(lambda: "ping" in tcp_srv.lines, timeout=7.0), f"No ping received: {tcp_srv.lines}"
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=5)
        pc_srv.close()
        tcp_srv.close()
        cap.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
    print("  PASS")


if __name__ == "__main__":
    test_static_files()
    test_cli_oneshot_wake()
    test_mqtt_tls_grace_and_off_cmd()
    test_mqtt_plain_online_sync_and_wake_while_online()
    test_bemfa_tcp_protocol()
    print("\nALL E2E TESTS PASSED!")
