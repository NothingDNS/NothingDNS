"""Response and request boundaries for the Python client."""

import json

import pytest
import requests

from nothingdns import NothingDNSClient, NothingDNSValidationError, Transport, from_env


def test_explicit_timeout_wins(monkeypatch):
    """An unused environment default must not be evaluated."""
    monkeypatch.setenv("NOTHINGDNS_TIMEOUT", "invalid")
    with from_env(timeout=2) as client:
        assert client._transport.timeout == 2


@pytest.fixture
def reply(monkeypatch):
    """Respond after requests has prepared the JSON, without using a socket."""
    response = requests.Response()
    response.status_code = 200
    response._content = b"{}"

    def send(self, request, **kwargs):
        response.request = request
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    return response


def test_no_sources(reply):
    """Go encodes a nil slice as null."""
    reply._content = b"null"
    assert NothingDNSClient().blocklists.sources() == []


def test_string_sequence(reply):
    """Keep one host or network intact."""
    client = NothingDNSClient()
    client.zones.create("example", "ns.example.")
    assert json.loads(reply.request.body)["nameservers"] == ["ns.example."]
    client.acl.set_recursion("192.0.2.0/24")
    assert json.loads(reply.request.body)["networks"] == ["192.0.2.0/24"]


@pytest.mark.parametrize("body", [b"", b"NaN", b"Infinity"])
def test_invalid_response(reply, body):
    """JSON reads require a document with valid numbers."""
    reply._content = body
    with pytest.raises(NothingDNSValidationError):
        Transport().get("/status")


def test_request_encoding(reply):
    """Local encoding errors retain the SDK's validation type."""
    with pytest.raises(NothingDNSValidationError):
        Transport().put("/config", json={"rate": float("inf")})


@pytest.mark.parametrize("body", [b"[]", b'{"nodes":[null]}'])
def test_node_envelope(reply, body):
    """Malformed envelopes and rows must not invent an empty cluster or node."""
    reply._content = body
    with pytest.raises(NothingDNSValidationError):
        NothingDNSClient().cluster.nodes()


def test_preserve_query(reply):
    """Additional parameters remain distinct from the original query."""
    Transport().get("/status?a=1", params={"b": 2})
    assert reply.request.url.endswith("/status?a=1&b=2")


@pytest.mark.parametrize("timeout", [None, (3.0, 30.0), 5])
def test_timeouts_that_requests_accepts_are_kept(timeout) -> None:
    assert Transport("http://127.0.0.1:1", timeout=timeout).timeout == timeout
