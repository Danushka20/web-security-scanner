from __future__ import annotations

import uuid
from typing import Iterable
from urllib.parse import parse_qsl, urlparse

from .http_client import fetch, render_form_request, replace_query_params
from .models import Finding, FormField, FormTarget, PageTarget


TEXT_INPUT_TYPES = {
    "text",
    "search",
    "url",
    "email",
    "tel",
    "number",
    "textarea",
    "select",
    "",
}

SQL_ERROR_PATTERNS = (
    "sql syntax",
    "sqlite error",
    "mysql",
    "mariadb",
    "postgresql",
    "sqlstate",
    "odbc",
    "unclosed quotation mark",
    "database error",
    "syntax error",
    "pdoexception",
)


def _probe_payload() -> str:
    token = uuid.uuid4().hex[:12]
    return f"sqli_probe_{token}'"


def _text_fields(fields: Iterable[FormField]) -> list[FormField]:
    selected: list[FormField] = []
    for field in fields:
        if field.name and field.field_type.lower() in TEXT_INPUT_TYPES:
            selected.append(field)
    return selected


def _snippet(body: str, marker: str, width: int = 80) -> str:
    index = body.lower().find(marker.lower())
    if index == -1:
        return marker
    start = max(0, index - width)
    end = min(len(body), index + len(marker) + width)
    return body[start:end].replace("\n", " ").replace("\r", " ")


def _looks_like_sql_error(body: str) -> bool:
    lowered = body.lower()
    return any(pattern in lowered for pattern in SQL_ERROR_PATTERNS)


def _scan_url_parameter(page: PageTarget, parameter: str, payload: str, timeout: int) -> Finding | None:
    parsed = urlparse(page.final_url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    if parameter not in params:
        return None
    params[parameter] = payload
    mutated_url = replace_query_params(page.final_url, params)
    response = fetch(mutated_url, method="GET", timeout=timeout)
    if response.status_code >= 500 or _looks_like_sql_error(response.body):
        return Finding(
            category="sqli",
            severity="medium",
            title="Potential SQL injection indicator",
            url=mutated_url,
            parameter=parameter,
            method="GET",
            detail="The probe triggered an error response that resembles a database or SQL error.",
            evidence=_snippet(response.body, payload),
            remediation="Use parameterized queries and avoid string concatenation in database calls.",
        )
    return None


def _scan_form_field(
    page: PageTarget,
    form: FormTarget,
    field_name: str,
    payload: str,
    timeout: int,
    include_post_forms: bool,
) -> Finding | None:
    method = form.method.lower() or "get"
    if method == "post" and not include_post_forms:
        return None

    action_url, data, request_method = render_form_request(page.final_url, form, {field_name: payload})
    response = fetch(action_url, method=request_method, data=data, timeout=timeout)
    if response.status_code >= 500 or _looks_like_sql_error(response.body):
        return Finding(
            category="sqli",
            severity="medium",
            title="Potential SQL injection indicator in form response",
            url=action_url,
            parameter=field_name,
            method=request_method,
            detail="Submitting the probe caused an error response that resembles a SQL/database failure.",
            evidence=_snippet(response.body, payload),
            remediation="Use prepared statements and parameterized queries for form handling.",
        )
    return None


def detect_sqli(
    page: PageTarget,
    *,
    timeout: int = 10,
    include_post_forms: bool = False,
) -> list[Finding]:
    if page.status_code == 0:
        return []

    payload = _probe_payload()
    findings: list[Finding] = []

    parsed = urlparse(page.final_url)
    query_parameters = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    for parameter in query_parameters:
        finding = _scan_url_parameter(page, parameter, payload, timeout)
        if finding is not None:
            findings.append(finding)

    for form in page.forms:
        for field in _text_fields(form.fields):
            finding = _scan_form_field(
                page,
                form,
                field.name,
                payload,
                timeout,
                include_post_forms,
            )
            if finding is not None:
                findings.append(finding)

    return findings
