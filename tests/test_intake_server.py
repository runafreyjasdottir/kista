#!/usr/bin/env python3
"""Tests for the Kista Desk intake endpoint core (no live socket).

process_request is driven directly: the store path, the token gate,
and the no-secret-in-response rule are all proven without a network.
"""

import json

import pytest

import scripts.credstore as cs
import scripts.kista_intake_server as srv


@pytest.fixture
def staged(tmp_path, monkeypatch):
    """Stage an isolated agents root and a known intake token."""
    monkeypatch.setattr(cs, "AGENTS_ROOT", tmp_path / ".kista")
    monkeypatch.setattr(cs, "AGENT_NAME", None)
    monkeypatch.delenv("KISTA_DIR", raising=False)
    monkeypatch.delenv("KISTA_AGENT", raising=False)
    token_file = tmp_path / "intake.token"
    token_file.write_text("test-token-123")
    monkeypatch.setattr(srv, "TOKEN_FILE", token_file)
    return tmp_path


def _stored_entry(agent, service):
    cs._set_vault_dir(cs.AGENTS_ROOT / agent)
    key = cs._get_key()
    vault = cs._load_vault(key)
    return vault.get("entries", {}).get(service)


class TestIntakeEndpoint:
    def test_store_path(self, staged):
        body = json.dumps({"service": "desk", "username": "u",
                           "password": "srv-pw-1", "agent": "yrsa"}).encode()
        status, resp = srv.process_request(body, "Bearer test-token-123")
        assert status == 200
        assert resp["service"] == "desk"
        assert "yrsa" in resp["vault"]
        assert "srv-pw-1" not in json.dumps(resp)
        entry = _stored_entry("yrsa", "desk")
        assert entry is not None
        assert entry["password"] == "srv-pw-1"

    def test_default_agent_is_yrsa(self, staged):
        body = json.dumps({"service": "desk2", "password": "p"}).encode()
        status, resp = srv.process_request(body, "Bearer test-token-123")
        assert status == 200
        assert resp["vault"].endswith("yrsa")
        assert _stored_entry("yrsa", "desk2") is not None

    def test_wrong_token_refused_and_stores_nothing(self, staged):
        body = json.dumps({"service": "desk", "password": "x"}).encode()
        status, resp = srv.process_request(body, "Bearer wrong-token")
        assert status == 401
        assert not (cs.AGENTS_ROOT / "yrsa" / "vault.json.enc").exists()

    def test_missing_token_refused(self, staged):
        body = json.dumps({"service": "desk", "password": "x"}).encode()
        status, _ = srv.process_request(body, None)
        assert status == 401

    def test_malformed_json_rejected(self, staged):
        status, resp = srv.process_request(b"{nope", "Bearer test-token-123")
        assert status == 400
        assert "error" in resp

    def test_missing_service_rejected(self, staged):
        body = json.dumps({"username": "x"}).encode()
        status, _ = srv.process_request(body, "Bearer test-token-123")
        assert status == 400
        assert not (cs.AGENTS_ROOT / "yrsa" / "vault.json.enc").exists()


class TestBindConfiguration:
    """v2.1.1: the bind is configuration, never a code literal.

    Fixtures stay inside the loopback range on purpose: no real
    interface address appears in this repo, tests included.
    """

    def test_default_bind_is_loopback(self, monkeypatch):
        monkeypatch.delenv("KISTA_INTAKE_HOST", raising=False)
        monkeypatch.delenv("KISTA_INTAKE_PORT", raising=False)
        host, port = srv.bind_address()
        assert host == "127.0.0.1"
        assert port == 18711

    def test_bind_comes_from_environment(self, monkeypatch):
        monkeypatch.setenv("KISTA_INTAKE_HOST", "127.0.0.2")
        monkeypatch.setenv("KISTA_INTAKE_PORT", "18712")
        assert srv.bind_address() == ("127.0.0.2", 18712)
