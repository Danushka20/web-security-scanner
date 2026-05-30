from __future__ import annotations

from .models import Finding, PageTarget


SECURITY_HEADERS = {
    "content-security-policy": (
        "Add a Content-Security-Policy header to reduce the impact of script injection."
    ),
    "x-frame-options": (
        "Add X-Frame-Options or frame-ancestors in Content-Security-Policy to reduce clickjacking risk."
    ),
    "x-content-type-options": "Add X-Content-Type-Options: nosniff to prevent MIME sniffing.",
    "referrer-policy": "Add a Referrer-Policy header to control how much referrer data is shared.",
    "permissions-policy": "Add a Permissions-Policy header to limit browser feature access.",
}


def _cookie_attributes(cookie: str) -> set[str]:
    parts = [part.strip().lower() for part in cookie.split(";")[1:]]
    attributes: set[str] = set()
    for part in parts:
        if "=" in part:
            attributes.add(part.split("=", 1)[0].strip())
        else:
            attributes.add(part)
    return attributes


def check_security_headers(page: PageTarget) -> list[Finding]:
    if page.status_code == 0:
        return []

    findings: list[Finding] = []
    headers = {key.lower(): value for key, value in page.headers.items()}
    scheme = page.final_url.split(":", 1)[0].lower()

    for header_name, remediation in SECURITY_HEADERS.items():
        if header_name not in headers:
            findings.append(
                Finding(
                    category="security-headers",
                    severity="medium",
                    title=f"Missing {header_name}",
                    url=page.final_url,
                    detail=f"The response does not include the {header_name} header.",
                    evidence="",
                    remediation=remediation,
                )
            )

    if scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            Finding(
                category="security-headers",
                severity="medium",
                title="Missing strict-transport-security",
                url=page.final_url,
                detail="HTTPS is in use, but the response does not include Strict-Transport-Security.",
                remediation="Add HSTS once the site is stable on HTTPS.",
            )
        )

    for cookie in page.set_cookie_headers:
        attributes = _cookie_attributes(cookie)
        if "httponly" not in attributes:
            findings.append(
                Finding(
                    category="security-headers",
                    severity="medium",
                    title="Cookie missing HttpOnly",
                    url=page.final_url,
                    detail="A Set-Cookie header does not include the HttpOnly attribute.",
                    evidence=cookie,
                    remediation="Mark session cookies as HttpOnly so JavaScript cannot read them.",
                )
            )
        if scheme == "https" and "secure" not in attributes:
            findings.append(
                Finding(
                    category="security-headers",
                    severity="medium",
                    title="Cookie missing Secure",
                    url=page.final_url,
                    detail="A Set-Cookie header does not include the Secure attribute on an HTTPS page.",
                    evidence=cookie,
                    remediation="Mark sensitive cookies as Secure so browsers only send them over HTTPS.",
                )
            )
        if "samesite" not in attributes:
            findings.append(
                Finding(
                    category="security-headers",
                    severity="low",
                    title="Cookie missing SameSite",
                    url=page.final_url,
                    detail="A Set-Cookie header does not include SameSite.",
                    evidence=cookie,
                    remediation="Set SameSite=Lax or SameSite=Strict unless cross-site use is required.",
                )
            )

    return findings
