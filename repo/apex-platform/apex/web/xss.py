"""Reflection context analysis for cross-site scripting.

The classifier looks at where a probe was reflected in an HTML document and
whether HTML metacharacters survive unencoded. It distinguishes reflection in
HTML text, tag attributes, URL attributes, script, style, comments and RCDATA
elements. Reflection is never reported as script execution: that needs browser
evidence, which this module does not provide.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_URL_ATTRS = {"href", "src", "action", "formaction", "data", "poster", "background", "cite"}
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>]*)""", re.S)
_ENCODED_MARKERS = ("&lt;", "&#60;", "&#x3c;", "&#x3C;", "&quot;", "&#34;", "&#x22;", "&#39;", "&#x27;")


@dataclass(frozen=True)
class ReflectionContext:
    kind: str                       # html_text | attribute | url_attribute | script | style | comment | rcdata | tag | encoded | none
    detail: str = ""
    executable_potential: bool = False
    encoded: bool = False

    def to_dict(self) -> dict:
        return {"kind": self.kind, "detail": self.detail,
                "executable_potential": self.executable_potential, "encoded": self.encoded}


def _inside(prefix: str, open_tag: str, close_tag: str) -> bool:
    last_open = prefix.lower().rfind(open_tag)
    last_close = prefix.lower().rfind(close_tag)
    return last_open != -1 and last_open > last_close


def _attribute_at(tag_start: int, prefix: str) -> tuple[str, str] | None:
    """Return (attribute_name, value_prefix) when the reflection is in an attribute value."""
    tag = prefix[tag_start:]
    lt_end = tag.find(" ")
    body_start = lt_end + 1 if lt_end != -1 else len(tag)
    for m in _ATTR_RE.finditer(tag, body_start):
        value_start = m.start(2)
        value_end = m.end(2)
        if value_start <= len(tag) and len(tag) <= value_end + 1:
            return m.group(1).lower(), m.group(2)[:1]
    # Reflection right after `attr=` with an empty value that the probe starts.
    m = re.search(r"([\w:-]+)\s*=\s*$", tag)
    if m:
        return m.group(1).lower(), ""
    return None


def classify_occurrence(html: str, index: int) -> ReflectionContext:
    prefix = html[:index]
    if _inside(prefix, "<!--", "-->"):
        return ReflectionContext("comment", "HTML comment", executable_potential=False)
    if _inside(prefix, "<script", "</script"):
        return ReflectionContext("script", "inline script", executable_potential=True)
    if _inside(prefix, "<style", "</style"):
        return ReflectionContext("style", "style element", executable_potential=False)
    for tag in ("textarea", "title"):
        if _inside(prefix, f"<{tag}", f"</{tag}"):
            return ReflectionContext("rcdata", f"{tag} element", executable_potential=False)
    last_lt, last_gt = prefix.rfind("<"), prefix.rfind(">")
    if last_lt > last_gt:
        attr = _attribute_at(last_lt, prefix)
        if attr:
            name, _ = attr
            if name in _URL_ATTRS:
                return ReflectionContext("url_attribute", f"attribute {name}", executable_potential=True)
            return ReflectionContext("attribute", f"attribute {name}", executable_potential=True)
        return ReflectionContext("tag", "inside a tag", executable_potential=False)
    return ReflectionContext("html_text", "HTML text", executable_potential=True)


def classify_reflection(html: str, marker: str) -> list[ReflectionContext]:
    """Classify every raw occurrence of ``marker``. Also detects encoded-only reflection."""
    out: list[ReflectionContext] = []
    if not html or not marker:
        return out
    start = 0
    while True:
        i = html.find(marker, start)
        if i == -1:
            break
        out.append(classify_occurrence(html, i))
        start = i + len(marker)
    if not out:
        # Is the marker present only in an HTML-encoded form?
        core = marker.strip("<>\"'")
        if core:
            for enc in _ENCODED_MARKERS:
                if enc in html and core in html:
                    return [ReflectionContext("encoded", "marker appears HTML/attribute-encoded",
                                              executable_potential=False, encoded=True)]
    return out


def summarize_contexts(contexts: list[ReflectionContext]) -> dict:
    """Summarise contexts: primary kind, all kinds, and whether any can execute."""
    if not contexts:
        return {"primary": "none", "kinds": [], "executable_potential": False, "encoded": False,
                "detail": "marker not found"}
    kinds = sorted({c.kind for c in contexts})
    primary = contexts[0]
    return {
        "primary": primary.kind,
        "kinds": kinds,
        "executable_potential": any(c.executable_potential for c in contexts),
        "encoded": all(c.encoded for c in contexts),
        "detail": "; ".join(sorted({f"{c.kind} ({c.detail})" for c in contexts if c.detail})),
    }
