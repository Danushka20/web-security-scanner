"""Web security scanner package."""

from .models import Finding, FormField, FormTarget, PageTarget, ScanReport

__all__ = [
    "Finding",
    "FormField",
    "FormTarget",
    "PageTarget",
    "ScanReport",
]
