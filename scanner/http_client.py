from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

from .models import FormField, FormTarget


DEFAULT_USER_AGENT = "WebSecurityScanner/1.0 (+educational)"
MAX_RESPONSE_BYTES = 1_000_000


@dataclass(slots=True)
class HttpResponse:
    requested_url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    set_cookie_headers: list[str]
    body: str
    error: str | None = None


def normalized_netloc(parsed_url) -> str:
    hostname = (parsed_url.hostname or "").lower()
    port = parsed_url.port
    if not hostname:
        return parsed_url.netloc.lower()

    default_port = 443 if parsed_url.scheme == "https" else 80 if parsed_url.scheme == "http" else None
    if port and port != default_port:
        return f"{hostname}:{port}"
    return hostname


def normalize_url(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    return urlunparse(
        (
            parsed.scheme.lower(),
            normalized_netloc(parsed),
            path,
            parsed.params,
            parsed.query,
            "",
        )
    )


def origin_tuple(url: str) -> tuple[str, str, int | None]:
    parsed = urlparse(url)
    port = parsed.port
    if port is None:
        if parsed.scheme == "https":
            port = 443
        elif parsed.scheme == "http":
            port = 80
    return parsed.scheme.lower(), (parsed.hostname or "").lower(), port


def same_origin(left: str, right: str) -> bool:
    return origin_tuple(left) == origin_tuple(right)


def is_html_content_type(content_type: str) -> bool:
    lowered = content_type.lower()
    return "text/html" in lowered or "application/xhtml+xml" in lowered


def replace_query_params(url: str, updates: Mapping[str, str]) -> str:
    parsed = urlparse(url)
    items = parse_qsl(parsed.query, keep_blank_values=True)
    remaining_updates = dict(updates)
    merged: list[tuple[str, str]] = []

    for key, value in items:
        if key in remaining_updates:
            merged.append((key, remaining_updates.pop(key)))
        else:
            merged.append((key, value))

    for key, value in remaining_updates.items():
        merged.append((key, value))

    query = urlencode(merged, doseq=True)
    return urlunparse(parsed._replace(query=query))


def render_form_request(
    page_url: str,
    form: FormTarget,
    overrides: Mapping[str, str],
) -> tuple[str, bytes | None, str]:
    action_url = urljoin(page_url, form.action or page_url)
    payload_fields = {field.name: field.value for field in form.fields if field.name}
    payload_fields.update(overrides)
    method = form.method.lower()

    if method == "get":
        return replace_query_params(action_url, payload_fields), None, "GET"

    encoded = urlencode(payload_fields, doseq=True).encode("utf-8")
    return action_url, encoded, "POST"


def _decode_body(data: bytes, content_type: str) -> str:
    charset = "utf-8"
    lowered = content_type.lower()
    if "charset=" in lowered:
        charset = lowered.split("charset=", 1)[1].split(";", 1)[0].strip() or "utf-8"
    return data.decode(charset, errors="replace")


def _response_metadata(response) -> tuple[dict[str, str], list[str]]:
    headers = {key.lower(): value for key, value in response.headers.items()}
    set_cookie_headers = [str(value) for value in response.headers.get_all("Set-Cookie", [])]
    return headers, set_cookie_headers


def fetch(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    timeout: int = 10,
    user_agent: str = DEFAULT_USER_AGENT,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> HttpResponse:
    request_headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    if data is not None and "Content-Type" not in request_headers:
        request_headers["Content-Type"] = "application/x-www-form-urlencoded"

    request = Request(url, data=data, headers=request_headers, method=method.upper())
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read(max_bytes)
            headers, set_cookie_headers = _response_metadata(response)
            content_type = headers.get("content-type", "")
            body = _decode_body(raw, content_type) if method.upper() != "HEAD" else ""
            return HttpResponse(
                requested_url=url,
                final_url=response.geturl(),
                status_code=getattr(response, "status", 200),
                headers=headers,
                set_cookie_headers=set_cookie_headers,
                body=body,
            )
    except HTTPError as exc:
        raw = exc.read(max_bytes)
        headers, set_cookie_headers = _response_metadata(exc)
        content_type = headers.get("content-type", "")
        body = _decode_body(raw, content_type) if method.upper() != "HEAD" else ""
        return HttpResponse(
            requested_url=url,
            final_url=exc.geturl() or url,
            status_code=exc.code,
            headers=headers,
            set_cookie_headers=set_cookie_headers,
            body=body,
            error=f"HTTPError {exc.code}",
        )
    except URLError as exc:
        return HttpResponse(
            requested_url=url,
            final_url=url,
            status_code=0,
            headers={},
            set_cookie_headers=[],
            body="",
            error=str(getattr(exc, "reason", exc)),
        )
