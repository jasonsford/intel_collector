"""Offline test suite for intel_collector.

All network access is mocked or pointed at a localhost test server; the suite
never contacts real threat-intel APIs.
"""
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import requests

import intel_collector as ic


# ── Input validation ─────────────────────────────────────────────────────────

def test_valid_domains():
    assert ic.validate_domain("example.com")
    assert ic.validate_domain("sub.domain.co.uk")
    assert ic.validate_domain("EXAMPLE.COM")  # case-insensitive


@pytest.mark.parametrize("bad", ["", "nodot", "-bad.com", "bad-.com", "exa mple.com", "example..com", "example.c"])
def test_invalid_domains(bad):
    assert not ic.validate_domain(bad)


def test_unicode_domains_are_valid():
    assert ic.validate_domain("münchen.de")
    assert ic.validate_domain("日本.jp")


def test_normalize_domain_to_punycode():
    assert ic.normalize_domain("münchen.de") == "xn--mnchen-3ya.de"
    assert ic.normalize_domain("日本.jp") == "xn--wgv71a.jp"
    assert ic.normalize_domain("EXAMPLE.COM") == "example.com"  # lowercased
    assert ic.normalize_domain("example.com") == "example.com"  # ASCII passthrough
    assert ic.validate_domain("xn--bcher-kva.de")               # already-punycode input


def test_valid_ips():
    assert ic.validate_ip("8.8.8.8")
    assert ic.validate_ip("2001:4860:4860::8888")  # public IPv6 (Google DNS)


@pytest.mark.parametrize("bad", [
    "127.0.0.1", "10.0.0.1", "192.168.1.1",  # private IPv4
    "169.254.169.254",                       # link-local (cloud metadata)
    "224.0.0.1", "ff02::1",                  # multicast v4/v6
    "::1", "fe80::1",                        # IPv6 loopback / link-local
    "fe80::1%eth0",                          # zone-ID scoped address
    "8.8.8.999", "localhost", "::gg",        # malformed
])
def test_invalid_or_unsupported_ips(bad):
    # Private/reserved/loopback/link-local/multicast ranges, scoped addresses,
    # and malformed input are rejected by design
    assert not ic.validate_ip(bad)


@pytest.mark.parametrize("h", ["a" * 32, "a" * 40, "A" * 64, "0123456789abcdef" * 8])
def test_valid_hashes(h):
    assert ic.validate_hash(h)


@pytest.mark.parametrize("h", [
    "a" * 31,
    "a" * 33,
    "g" * 64,
    "a" * 53 + "?admin=true",   # query-string breakout attempt
    "a" * 32 + "/" + "b" * 31,  # extra path segment attempt
])
def test_invalid_or_crafted_hashes(h):
    # Non-hex strings of valid length must be rejected: several sources
    # interpolate the indicator into URL paths, so "?", "/" etc. would
    # otherwise break out of the intended endpoint.
    assert not ic.validate_hash(h)


def test_find_rejects_crafted_hash():
    collector = ic.IntelCollector(rate_limit_delay=0)
    with pytest.raises(ValueError):
        collector.find("a" * 53 + "?admin=true")


# ── Cache hygiene (secrets must never reach the cache database) ─────────────

def _resp(status, url):
    return SimpleNamespace(status_code=status, request=SimpleNamespace(url=url))


def test_is_cacheable_excludes_auth_endpoints():
    assert not ic._is_cacheable(_resp(200, "https://api.crowdstrike.com/oauth2/token"))
    assert not ic._is_cacheable(_resp(200, "https://login.microsoftonline.com/tenant/oauth2/v2.0/token"))
    assert ic._is_cacheable(_resp(200, "https://www.virustotal.com/api/v3/files/abc123"))
    assert not ic._is_cacheable(_resp(500, "https://www.virustotal.com/api/v3/files/abc123"))


@pytest.fixture()
def local_server():
    """Localhost HTTP server that counts GET/POST hits. Yields (base_url, hits)."""
    hits = {"GET": 0, "POST": 0}

    class Handler(BaseHTTPRequestHandler):
        def _respond(self):
            hits[self.command] += 1
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _respond
        do_POST = _respond

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", hits
    finally:
        srv.shutdown()


def test_cache_serves_gets_but_never_posts(local_server):
    base, hits = local_server
    requests.get(f"{base}/data")
    requests.get(f"{base}/data")
    assert hits["GET"] == 1, "identical GETs should be served from cache"

    requests.post(f"{base}/oauth2/token", data={"client_secret": "x"})
    requests.post(f"{base}/oauth2/token", data={"client_secret": "x"})
    assert hits["POST"] == 2, "POST responses must never be cached"


def test_post_bodies_never_persist_in_cache_db(local_server):
    base, _ = local_server
    requests.get(f"{base}/warmup")  # ensure the cache database exists
    marker = "UNIQUE_SECRET_MARKER_9f3a2b"
    requests.post(f"{base}/oauth2/token", data={"client_secret": marker})
    blobs = b"".join(p.read_bytes() for p in Path.cwd().glob("intel_cache.sqlite*"))
    assert marker.encode() not in blobs


# ── Stratosphere exact matching ──────────────────────────────────────────────

def test_strato_requires_exact_line_match():
    csv_text = "attacker\n11.2.3.45\n5.6.7.8\n"
    with patch.object(ic.requests, "get", return_value=MagicMock(status_code=200, text=csv_text)):
        assert ic.strato_query("5.6.7.8") is not None
        assert ic.strato_query("1.2.3.4") is None, "substring of a listed IP must not match"


# ── NetAPI source ────────────────────────────────────────────────────────────

def test_netapi_registered_as_keyless_domain_ip_source():
    entry = next(s for s in ic.SOURCES_REGISTRY if s["name"] == "NetAPI")
    assert entry["env_keys"] == []
    assert entry["types"] == {"domain", "ip"}


def test_netapi_returns_listed_record():
    resp = MagicMock(status_code=200)
    resp.json.return_value = {"listed_now": True, "listed_ever": True, "threat_type": "c2"}
    with patch.object(ic.requests.Session, "get", return_value=resp):
        out = ic.netapi_query("1.2.3.4", "ip")
    assert out and out["threat_type"] == "c2"


def test_netapi_unlisted_returns_none():
    resp = MagicMock(status_code=200)
    resp.json.return_value = {"listed_now": False, "listed_ever": False}
    with patch.object(ic.requests.Session, "get", return_value=resp):
        assert ic.netapi_query("example.com", "domain") is None


def test_netapi_error_status_returns_none():
    with patch.object(ic.requests.Session, "get", return_value=MagicMock(status_code=500, text="boom")):
        assert ic.netapi_query("example.com", "domain") is None


def test_netapi_network_error_returns_none():
    with patch.object(ic.requests.Session, "get", side_effect=ic.RequestException("down")):
        assert ic.netapi_query("example.com", "domain") is None


# ── Shodan endpoint selection ────────────────────────────────────────────────

def test_shodan_uses_dns_endpoint_for_domains():
    with patch.dict(os.environ, {"SHODAN_API_KEY": "testkey"}), \
         patch.object(ic.requests.Session, "get") as mock_get:
        mock_get.return_value = MagicMock(status_code=404)
        ic.shodan_query("example.com", "domain")
        assert "/shodan/dns/example.com" in mock_get.call_args[0][0]


def test_shodan_uses_host_endpoint_for_ips():
    with patch.dict(os.environ, {"SHODAN_API_KEY": "testkey"}), \
         patch.object(ic.requests.Session, "get") as mock_get:
        mock_get.return_value = MagicMock(status_code=404)
        ic.shodan_query("8.8.8.8", "ip")
        assert "/shodan/host/8.8.8.8" in mock_get.call_args[0][0]


# ── find() orchestration ─────────────────────────────────────────────────────

def test_find_lowercases_hashes_and_saves_report(tmp_path):
    seen = {}

    def fake(ind, t=None):
        seen["indicator"], seen["type"] = ind, t
        return {"ok": True}

    entry = {"name": "FakeSource", "env_keys": [], "types": {"hash"}, "func": fake}
    ic.SOURCES_REGISTRY.append(entry)
    try:
        collector = ic.IntelCollector(output_dir=str(tmp_path), rate_limit_delay=0)
        result = collector.find("A" * 64, sources=["FakeSource"])
        assert seen == {"indicator": "a" * 64, "type": "hash"}
        assert result.query_value == "a" * 64
        assert result.results == {"FakeSource": {"ok": True}}
        assert result.output_path and Path(result.output_path).exists()
    finally:
        ic.SOURCES_REGISTRY.remove(entry)


def test_find_normalizes_domain_to_punycode(tmp_path):
    seen = {}

    def fake(ind, t=None):
        seen["indicator"] = ind
        return None

    entry = {"name": "FakeDomainSource", "env_keys": [], "types": {"domain"}, "func": fake}
    ic.SOURCES_REGISTRY.append(entry)
    try:
        collector = ic.IntelCollector(output_dir=str(tmp_path), rate_limit_delay=0)
        result = collector.find("münchen.de", sources=["FakeDomainSource"])
        assert seen["indicator"] == "xn--mnchen-3ya.de"
        assert result.query_value == "xn--mnchen-3ya.de"
    finally:
        ic.SOURCES_REGISTRY.remove(entry)


def test_find_omits_sources_without_data(tmp_path):
    entry = {"name": "EmptySource", "env_keys": [], "types": {"hash"}, "func": lambda ind, t=None: None}
    ic.SOURCES_REGISTRY.append(entry)
    try:
        collector = ic.IntelCollector(output_dir=str(tmp_path), rate_limit_delay=0)
        result = collector.find("a" * 64, sources=["EmptySource"])
        assert result.results == {}
        assert result.output_path is None
    finally:
        ic.SOURCES_REGISTRY.remove(entry)


# ── Web helper ───────────────────────────────────────────────────────────────

def test_web_helper_rejects_garbage():
    out = ic.get_intel_results("!!!not-an-indicator!!!", save=False)
    assert out.get("status") == 400


def test_web_helper_rejects_crafted_hash():
    out = ic.get_intel_results("a" * 53 + "?admin=true", save=False)
    assert out.get("status") == 400