"""Test-only mitmproxy script: dial 127.0.0.1:$GW_TEST_UPSTREAM_PORT instead of the real host.

Everything the gateway sees (CONNECT target, SNI, Host, allow_hosts) still says api.github.com;
only the TCP dial is redirected, after the add-on has made all its decisions.
"""
import os


def server_connect(data):
    data.server.address = ("127.0.0.1", int(os.environ["GW_TEST_UPSTREAM_PORT"]))
