"""M3: canned provider responses only, never real DNS or a provider account."""
from __future__ import annotations

import io
import json
import socket
import sys
from email.message import Message
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from web_module import search, tools  # noqa: E402


@pytest.fixture()
def provider(monkeypatch):
    for name in ("WEB_SEARCH_BACKEND", "SEARXNG_URL", "BRAVE_SEARCH_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    sent = []
    replies = []
    resolved = []

    def resolve(host, port, **kwargs):
        resolved.append(host)
        address = "93.184.216.34"
        if host == "private.invalid":
            address = "127.0.0.1"  # no real network; policy must omit this result
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    class Stub:
        def open(self, request, timeout):
            sent.append(request)
            return replies.pop(0)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(tools, "_build_opener", lambda _: Stub())
    return sent, replies, resolved


def reply(payload, status=200):
    response = io.BytesIO(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
    response.headers = Message()
    response.headers["Content-Type"] = "application/json; charset=utf-8"
    response.status = status
    return response


def test_no_backend_or_missing_credential_makes_no_request(provider, monkeypatch):
    sent, _, resolved = provider
    for name, code in (("none", "UNSUPPORTED"), ("unknown", "UNSUPPORTED"),
                       ("brave", "UNAVAILABLE"), ("searxng", "UNAVAILABLE")):
        monkeypatch.setenv("WEB_SEARCH_BACKEND", name)
        with pytest.raises(tools.ToolFailure) as err:
            tools.web_search("pine trees")
        assert err.value.code == code
    assert sent == resolved == []


@pytest.mark.parametrize("query,count", [("", 1), (" ", 1), ("x" * 513, 1), (12, 1), ("a", True),
                                         ("a", 0), ("a", 21), ("a", 1.1)])
def test_validates_without_io(provider, query, count):
    with pytest.raises(tools.ToolFailure, match="INVALID_ARGUMENT"):
        tools.web_search(query, count)
    assert provider == ([], [], [])


def test_searxng_encoding_filters_links_without_fetching_results(provider, monkeypatch):
    monkeypatch.setenv("WEB_SEARCH_BACKEND", "searxng")
    monkeypatch.setenv("SEARXNG_URL", "https://engine.test/prefix/")
    sent, replies, resolved = provider
    replies.append(reply({"results": [
        {"title": "skip", "url": "https://private.invalid/page"},
        {"title": "路书", "url": "https://docs.test/article", "content": "行程"},
        {"title": "duplicate", "url": "https://docs.test/article#same"},
        {"title": "tail", "url": "https://notes.test/"},
    ]}))
    assert tools.web_search("行程 & route", 2) == {
        "results": [{"title": "路书", "url": "https://docs.test/article", "snippet": "行程"},
                    {"title": "tail", "url": "https://notes.test/", "snippet": ""}],
        "truncated": False,
    }
    assert len(sent) == 1
    url = urlsplit(sent[0].full_url)
    assert url.path == "/prefix/search" and url.netloc == "engine.test"
    assert parse_qs(url.query) == {"q": ["行程 & route"], "format": ["json"]}
    assert "X-subscription-token" not in dict(sent[0].header_items())
    assert "private.invalid" in resolved and "docs.test" in resolved


def test_brave_header_is_provider_only_and_no_follow(provider, monkeypatch):
    monkeypatch.setenv("WEB_SEARCH_BACKEND", "brave")
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "mock-provider-value")
    sent, replies, _ = provider
    replies.append(reply({"web": {"results": [
        {"title": "Tree", "url": "https://docs.test/", "description": "pine"},
    ]}}))
    result = tools.web_search("trees", 3)
    assert result["results"][0]["snippet"] == "pine"
    assert sent[0].get_header("X-subscription-token") == "mock-provider-value"
    assert sent[0].full_url.startswith(search.BRAVE_ENDPOINT + "?")
    assert "mock-provider-value" not in sent[0].full_url
    redirect = reply({}, 302)
    redirect.headers["Location"] = "https://other.test/"
    replies.append(redirect)
    with pytest.raises(tools.ToolFailure, match="UNAVAILABLE") as err:
        tools.web_search("trees")
    assert "mock-provider-value" not in str(err.value)
    assert len(sent) == 2 and redirect.closed


@pytest.mark.parametrize("payload,code", [(b"oops", "UNAVAILABLE"), ({"other": []}, "UNAVAILABLE"),
                                          (b" " * (search.MAX_PROVIDER_BYTES + 1), "PAYLOAD_TOO_LARGE")])
def test_bad_provider_body_is_structured_and_closed(provider, monkeypatch, payload, code):
    monkeypatch.setenv("WEB_SEARCH_BACKEND", "searxng")
    monkeypatch.setenv("SEARXNG_URL", "https://engine.test")
    response = reply(payload)
    provider[1].append(response)
    with pytest.raises(tools.ToolFailure, match=code):
        tools.web_search("notes")
    assert response.closed


def test_result_budget_is_measured_after_json_encoding(provider, monkeypatch):
    monkeypatch.setenv("WEB_SEARCH_BACKEND", "searxng")
    monkeypatch.setenv("SEARXNG_URL", "https://engine.test")
    provider[1].append(reply({"results": [
        {"title": "标题" * 200, "url": f"https://docs.test/{i}", "content": "字" * 1000}
        for i in range(20)
    ]}))
    result = tools.web_search("notes", 20)
    assert 0 < len(result["results"]) < 20 and result["truncated"]
    assert tools._result_json_size(result) <= tools.MAX_RESULT_BYTES
