"""One real run: mitmdump + the add-on in regular mode, a local HTTPS "api.github.com", and requests."""
import datetime
import base64
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from conftest import FAKE, run

HERE = Path(__file__).parent
MITMDUMP = Path(sys.executable).with_name("mitmdump")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def upstream_cert(tmp):
    """A test CA and an api.github.com leaf it signed, so mitmproxy verifies upstream TLS for real."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "upstream test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.github.com")]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(2)
            .not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.github.com")]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    (tmp / "up-ca.pem").write_bytes(pem(ca))
    (tmp / "up-leaf.pem").write_bytes(pem(leaf) + leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return tmp / "up-ca.pem", tmp / "up-leaf.pem"


class Echo(BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        Echo.seen.append({"path": self.path, "auth": self.headers.get("Authorization"),
                          "proxy_auth": self.headers.get("Proxy-Authorization")})
        body = json.dumps({"you_sent": self.headers.get("Authorization")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Echo", self.headers.get("Authorization", ""))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def wait_port(port, proc, log, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            pytest.fail("mitmdump exited:\n" + log.read_text())
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.2)
    pytest.fail("mitmdump did not start:\n" + log.read_text())


@pytest.fixture
def stack(desk, tmp_path, monkeypatch):
    if not MITMDUMP.exists():
        pytest.skip("mitmdump not installed next to this python")
    try:
        up_port, proxy_port = free_port(), free_port()
    except OSError as e:
        pytest.skip(f"cannot bind local ports: {e}")
    up_ca, up_leaf = upstream_cert(tmp_path)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(up_leaf)
    server = ThreadingHTTPServer(("127.0.0.1", up_port), Echo)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    confdir = tmp_path / "ca"
    run("ca", "init", "--out", str(confdir), "--from-db")
    monkeypatch.setenv("GW_TEST_UPSTREAM_PORT", str(up_port))
    log = tmp_path / "mitmdump.log"
    cmd = [str(MITMDUMP), "--mode", f"regular@{proxy_port}", "--listen-host", "127.0.0.1",
           "-s", str(HERE.parent / "bouncer_mitm" / "addon.py"), "-s", str(HERE / "e2e_redirect.py"),
           "--set", f"confdir={confdir}", "--set", "connection_strategy=lazy",
           "--set", f"ssl_verify_upstream_trusted_ca={up_ca}", "--set", "stream_large_bodies=10m"]
    with open(log, "wb") as out:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, env=os.environ.copy())
    try:
        wait_port(proxy_port, proc, log)
        Echo.seen.clear()
        yield proxy_port, confdir / "mitmproxy-ca-cert.pem", log
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
        server.shutdown()
        shutil.rmtree(confdir, ignore_errors=True)


def test_end_to_end(stack, desk):
    port, box_ca, log = stack
    token, _, _ = desk.mint("project-a")
    proxies = {"https": f"http://project-a:{token}@127.0.0.1:{port}"}
    r = requests.get("https://api.github.com/user?per_page=1", headers={"Authorization": "Bearer gw_ph_GH_TOKEN"},
                     proxies=proxies, verify=str(box_ca), timeout=20)
    assert r.status_code == 200, log.read_text()
    # Upstream got the real value and no proxy credentials ...
    assert Echo.seen[-1] == {"path": "/user?per_page=1", "auth": "Bearer " + FAKE["GH_TOKEN"], "proxy_auth": None}
    # ... while the box only ever sees the placeholder, in headers and body.
    assert r.headers["X-Echo"] == "Bearer gw_ph_GH_TOKEN"
    assert r.json() == {"you_sent": "Bearer gw_ph_GH_TOKEN"}
    assert FAKE["GH_TOKEN"] not in r.text

    # git-style Basic credential echoed back base64-encoded (httpbin /headers style).
    r = requests.get("https://api.github.com/headers", auth=("x-access-token", "gw_ph_GH_TOKEN"),
                     proxies=proxies, verify=str(box_ca), timeout=20)
    assert Echo.seen[-1]["auth"] == "Basic " + base64.b64encode(f"x-access-token:{FAKE['GH_TOKEN']}".encode()).decode()
    echoed = r.json()["you_sent"]
    assert base64.b64decode(echoed[6:]).decode() == "x-access-token:gw_ph_GH_TOKEN"
    assert base64.b64decode(r.headers["X-Echo"][6:]).decode() == "x-access-token:gw_ph_GH_TOKEN"
    assert FAKE["GH_TOKEN"] not in r.text

    bad = {"https": f"http://project-a:gwt1_{'A' * 43}@127.0.0.1:{port}"}
    with pytest.raises(requests.exceptions.ProxyError, match="407"):
        requests.get("https://api.github.com/user", proxies=bad, verify=str(box_ca), timeout=20)
    assert len(Echo.seen) == 2

    kinds = [e["kind"] for e in desk.events()]
    assert "swap" in kinds and "auth" in kinds
    assert FAKE["GH_TOKEN"].encode() not in (desk.shared / "events.db").read_bytes()
