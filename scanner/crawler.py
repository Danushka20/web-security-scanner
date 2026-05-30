from __future__ import annotations

from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin

from .http_client import fetch, is_html_content_type, normalize_url, same_origin
from .models import FormField, FormTarget, PageTarget


class _ScannerHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[FormTarget] = []
        self._current_form: dict[str, object] | None = None
        self._current_textarea_index: int | None = None

    def handle_starttag(self, tag: str, attrs) -> None:
        attributes = {key.lower(): value for key, value in attrs}

        if tag == "a":
            href = attributes.get("href")
            if href:
                self.links.append(href)
            return

        if tag == "form":
            self._current_form = {
                "action": attributes.get("action", ""),
                "method": attributes.get("method", "get"),
                "fields": [],
            }
            return

        if self._current_form is None:
            return

        if tag == "input":
            name = attributes.get("name")
            if not name:
                return
            field_type = (attributes.get("type") or "text").lower()
            field = FormField(
                name=name,
                value=attributes.get("value", ""),
                field_type=field_type,
                required="required" in attributes,
            )
            self._current_form["fields"].append(field)  # type: ignore[index]
            return

        if tag == "textarea":
            name = attributes.get("name")
            if not name:
                return
            field = FormField(
                name=name,
                value="",
                field_type="textarea",
                required="required" in attributes,
            )
            fields = self._current_form["fields"]  # type: ignore[index]
            fields.append(field)
            self._current_textarea_index = len(fields) - 1
            return

        if tag == "select":
            name = attributes.get("name")
            if not name:
                return
            field = FormField(
                name=name,
                value="",
                field_type="select",
                required="required" in attributes,
            )
            self._current_form["fields"].append(field)  # type: ignore[index]
            return

    def handle_startendtag(self, tag: str, attrs) -> None:
        self.handle_starttag(tag, attrs)

    def handle_data(self, data: str) -> None:
        if self._current_form is None or self._current_textarea_index is None:
            return
        fields: list[FormField] = self._current_form["fields"]  # type: ignore[index]
        fields[self._current_textarea_index].value += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "textarea":
            self._current_textarea_index = None
            return

        if tag == "form" and self._current_form is not None:
            self.forms.append(
                FormTarget(
                    action=str(self._current_form["action"]),
                    method=str(self._current_form["method"]).lower(),
                    fields=list(self._current_form["fields"]),  # type: ignore[list-item]
                )
            )
            self._current_form = None
            self._current_textarea_index = None


def _extract_links_and_forms(html: str) -> tuple[list[str], list[FormTarget]]:
    parser = _ScannerHTMLParser()
    parser.feed(html)
    parser.close()
    return parser.links, parser.forms


def crawl(
    start_url: str,
    *,
    max_depth: int = 2,
    max_pages: int = 25,
    timeout: int = 10,
) -> list[PageTarget]:
    start_url = normalize_url(start_url)
    visited: set[str] = set()
    queued: set[str] = {start_url}
    queue = deque([(start_url, 0)])
    pages: list[PageTarget] = []

    while queue and len(pages) < max_pages:
        current_url, depth = queue.popleft()
        queued.discard(current_url)
        current_url = normalize_url(current_url)
        if current_url in visited:
            continue
        visited.add(current_url)

        response = fetch(current_url, method="GET", timeout=timeout)
        page = PageTarget(
            requested_url=current_url,
            final_url=normalize_url(response.final_url),
            status_code=response.status_code,
            content_type=response.headers.get("content-type", ""),
            headers=response.headers,
            set_cookie_headers=response.set_cookie_headers,
            body_length=len(response.body),
            body=response.body,
            error=response.error,
        )

        if (
            response.status_code < 400
            and response.body
            and is_html_content_type(page.content_type)
            and same_origin(start_url, page.final_url)
        ):
            raw_links, forms = _extract_links_and_forms(response.body)
            discovered_links: list[str] = []
            for raw_link in raw_links:
                absolute_link = normalize_url(urljoin(page.final_url, raw_link))
                if not same_origin(start_url, absolute_link):
                    continue
                if absolute_link not in discovered_links:
                    discovered_links.append(absolute_link)
                if depth < max_depth and absolute_link not in visited and absolute_link not in queued:
                    queue.append((absolute_link, depth + 1))
                    queued.add(absolute_link)

            page.links = discovered_links
            page.forms = forms

        pages.append(page)

    return pages
