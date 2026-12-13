"""Opt-in M3 search providers. No model, direct sockets or redirect following."""
from __future__ import annotations

import json
import os
import time
from typing import Any
from urllib.parse import urlencode

from . import tools

MAX_PROVIDER_BYTES = 512 * 1024
MAX_CANDIDATES = 40
SEARCH_TIMEOUT = 20.0
BRAVE_ENDPOINT = "https://api.search.brave.com/res/v1/web/search"


def _provider(query: str, count: int) -> tuple[str, str, str | None]:
    backend = os.environ.get("WEB_SEARCH_BACKEND", "none").strip().lower()
    if backend == "searxng":
        base = os.environ.get("SEARXNG_URL", "").strip().rstrip("/")
        if not base.startswith("https://") or "?" in base or "#" in base:
            raise tools.ToolFailure("UNAVAILABLE", "configure an HTTPS SEARXNG_URL without a query or fragment")
        url = base + "/search?" + urlencode({"q": query, "format": "json"})
        return backend, url, None
    if backend == "brave":
        token = os.environ.get("BRAVE_SEARCH_API_KEY", "")
        if not token or len(token) > 1024 or any(not 33 <= ord(c) <= 126 for c in token):
            raise tools.ToolFailure("UNAVAILABLE", "configure BRAVE_SEARCH_API_KEY")
        params = urlencode({"q": query, "count": count, "text_decorations": "false"})
        return backend, BRAVE_ENDPOINT + "?" + params, token
    raise tools.ToolFailure("UNSUPPORTED", "search backend not configured")


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise tools.ToolFailure("TIMEOUT", "search deadline exceeded")
    return remaining


def _request(backend: str, url: str, token: str | None, deadline: float) -> list[Any]:
    # One pinned request. A redirect is an upstream failure, never permission
    # to send the query or credential to a second host.
    try:
        target = tools.validate_url(url)
        response = tools._open_response(
            target, method="GET", timeout=min(tools.REQUEST_TIMEOUT_SECONDS, _remaining(deadline)),
            brave_token=token,
        )
        try:
            if tools._status_of(response) != 200 or tools._content_type(response.headers) != "application/json":
                raise tools.ToolFailure("UNAVAILABLE", "search provider did not return a JSON success response")
            body, truncated = tools._read_body(response, MAX_PROVIDER_BYTES, deadline)
        finally:
            response.close()
        if truncated:
            raise tools.ToolFailure("PAYLOAD_TOO_LARGE", "search provider response exceeds 512 KiB")
        payload = json.loads(body)
    except (ValueError, RecursionError, OSError):
        raise tools.ToolFailure("UNAVAILABLE", "invalid search provider response") from None
    if backend == "brave" and isinstance(payload, dict):
        payload = payload.get("web")
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise tools.ToolFailure("UNAVAILABLE", "search provider returned no results array")
    return payload["results"]


def search(query: str, count: int) -> dict[str, Any]:
    query = tools._require_str(query, "query").strip()
    if not 1 <= len(query) <= 512 or any(not c.isprintable() for c in query):
        raise tools.ToolFailure("INVALID_ARGUMENT", "query must be 1..512 printable characters")
    if not 1 <= tools._require_int(count, "count") <= 20:
        raise tools.ToolFailure("INVALID_ARGUMENT", "count must be within [1, 20]")
    deadline = time.monotonic() + SEARCH_TIMEOUT
    backend, url, token = _provider(query, count)
    candidates = _request(backend, url, token, deadline)
    items: list[dict[str, str]] = []
    result = {"results": items, "truncated": len(candidates) > MAX_CANDIDATES}
    seen: set[str] = set()
    snippet_field = "description" if backend == "brave" else "content"
    for row in candidates[:MAX_CANDIDATES]:
        _remaining(deadline)
        if len(items) >= count:
            result["truncated"] = True
            break
        if not isinstance(row, dict) or not isinstance(row.get("url"), str):
            continue
        title, description = row.get("title"), row.get(snippet_field) or ""
        if not isinstance(title, str) or not isinstance(description, str):
            continue
        # Drop malformed or disallowed links rather than returning them for a
        # second tool to follow. This validates DNS, never downloads the page.
        try:
            link = tools.validate_url(row["url"]).url
            title.encode("utf-8")
            description.encode("utf-8")
        except (tools.ToolFailure, ValueError, UnicodeError):
            continue
        if link in seen:
            continue
        seen.add(link)
        if len(title) > 300 or len(description) > 1000:
            result["truncated"] = True
        items.append({"title": title[:300], "url": link, "snippet": description[:1000]})
        if tools._result_json_size(result) > tools.MAX_RESULT_BYTES:
            items.pop()
            result["truncated"] = True
            break
    _remaining(deadline)
    return result
