"""Static JavaScript feature extraction using tree-sitter (no code execution)."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

import tree_sitter_javascript as tsjs
from tree_sitter import Language, Parser

_JS_LANGUAGE = Language(tsjs.language())
_PARSER = Parser(_JS_LANGUAGE)

# APIs / identifiers commonly seen in malicious or high-risk JS.
SUSPICIOUS_CALLEES = {
    "eval": "dynamic_code_execution",
    "Function": "dynamic_code_execution",
    "setTimeout": "timer_execution",
    "setInterval": "timer_execution",
    "atob": "obfuscation_decode",
    "btoa": "encoding",
    "unescape": "obfuscation_decode",
    "decodeURIComponent": "decode",
    "escape": "encoding",
    "document.write": "dom_injection",
    "document.writeln": "dom_injection",
}

SUSPICIOUS_MEMBER_CALLS = {
    ("document", "write"): "dom_injection",
    ("document", "writeln"): "dom_injection",
    ("document", "createElement"): "dynamic_dom",
    ("window", "setTimeout"): "timer_execution",
    ("window", "setInterval"): "timer_execution",
}

NETWORK_IDENTIFIERS = {"fetch", "XMLHttpRequest", "WebSocket", "navigator", "sendBeacon"}
STORAGE_IDENTIFIERS = {"localStorage", "sessionStorage", "cookie", "indexedDB"}

# DOM XSS sinks/sources (basic static signals; not proof of vulnerability).
DOM_SINKS = {
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln",
    "eval", "setTimeout", "setInterval", "Function", "location", "location.href",
    "location.assign", "location.replace", "src", "setAttribute",
}
DOM_SOURCES = {
    "location", "location.hash", "location.search", "location.href",
    "document.URL", "document.documentURI", "document.referrer",
    "window.name", "postMessage", "localStorage", "sessionStorage",
}

_HEX_RE = re.compile(r"\\x[0-9a-fA-F]{2}")
_UNICODE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
_LONG_HEX_BLOB_RE = re.compile(r"[0-9a-fA-F]{40,}")
_BASE64ISH_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
_IP_URL_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}")
_URL_RE = re.compile(r"https?://[^\s\"'`<>]+")


def _node_text(source: bytes, node: Any) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk(node: Any):
    yield node
    for child in node.children:
        yield from _walk(child)


def _callee_name(source: bytes, node: Any) -> str | None:
    # node is a call_expression
    fn = node.child_by_field_name("function")
    if fn is None:
        return None
    if fn.type == "identifier":
        return _node_text(source, fn)
    if fn.type == "member_expression":
        obj = fn.child_by_field_name("object")
        prop = fn.child_by_field_name("property")
        if obj is not None and prop is not None:
            obj_t = _node_text(source, obj)
            prop_t = _node_text(source, prop)
            return f"{obj_t}.{prop_t}"
        return _node_text(source, fn)
    return _node_text(source, fn)


def parse_js(source_code: str) -> dict[str, Any]:
    """Parse JS and return AST metadata (safe, no execution)."""
    source = source_code.encode("utf-8", errors="replace")
    tree = _PARSER.parse(source)
    root = tree.root_node
    return {
        "root_type": root.type,
        "has_error": root.has_error,
        "node_count": sum(1 for _ in _walk(root)),
    }


def extract_features(source_code: str) -> dict[str, Any]:
    """Extract static features from JavaScript source for risk scoring."""
    source = source_code.encode("utf-8", errors="replace")
    tree = _PARSER.parse(source)
    root = tree.root_node

    identifiers: Counter[str] = Counter()
    callees: Counter[str] = Counter()
    string_literals: list[str] = []
    suspicious_hits: list[dict[str, str]] = []
    dom_sink_hits: list[str] = []
    dom_source_hits: list[str] = []

    for node in _walk(root):
        if node.type == "identifier":
            identifiers[_node_text(source, node)] += 1
        elif node.type == "call_expression":
            name = _callee_name(source, node)
            if name:
                callees[name] += 1
                base = name.split(".")[-1]
                if name in SUSPICIOUS_CALLEES:
                    suspicious_hits.append({"kind": SUSPICIOUS_CALLEES[name], "value": name})
                elif base in SUSPICIOUS_CALLEES:
                    suspicious_hits.append({"kind": SUSPICIOUS_CALLEES[base], "value": name})
                # member-specific
                parts = name.split(".")
                if len(parts) == 2 and (parts[0], parts[1]) in SUSPICIOUS_MEMBER_CALLS:
                    suspicious_hits.append({"kind": SUSPICIOUS_MEMBER_CALLS[(parts[0], parts[1])], "value": name})
                # DOM sinks by callee
                if name in DOM_SINKS or base in DOM_SINKS:
                    dom_sink_hits.append(name)
        elif node.type in ("string", "template_string"):
            s = _node_text(source, node)
            if len(s) <= 2000:
                string_literals.append(s)
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            if left is not None:
                left_t = _node_text(source, left)
                base = left_t.split(".")[-1]
                if left_t in DOM_SINKS or base in DOM_SINKS:
                    dom_sink_hits.append(left_t)
                if left_t in DOM_SOURCES or base in DOM_SOURCES:
                    dom_source_hits.append(left_t)
        elif node.type == "member_expression":
            t = _node_text(source, node)
            if t in DOM_SOURCES:
                dom_source_hits.append(t)

    text = source_code
    hex_escapes = len(_HEX_RE.findall(text))
    unicode_escapes = len(_UNICODE_RE.findall(text))
    long_hex_blobs = len(_LONG_HEX_BLOB_RE.findall(text))
    base64ish = _BASE64ISH_RE.findall(text)
    urls = _URL_RE.findall(text)
    ip_urls = _IP_URL_RE.findall(text)

    max_string_len = max((len(s) for s in string_literals), default=0)
    avg_string_len = (sum(len(s) for s in string_literals) / len(string_literals)) if string_literals else 0.0

    long_identifiers = [name for name in identifiers if len(name) >= 20]
    short_identifiers = [name for name in identifiers if len(name) == 1]
    identifier_entropy = _shannon_entropy("".join(identifiers.keys()))

    network_hits = [n for n in NETWORK_IDENTIFIERS if identifiers.get(n, 0) > 0 or callees.get(n, 0) > 0]
    storage_hits = [n for n in STORAGE_IDENTIFIERS if identifiers.get(n, 0) > 0 or any(n in k for k in identifiers)]

    # Unique suspicious kinds (for explanation)
    seen = set()
    uniq_suspicious: list[dict[str, str]] = []
    for hit in suspicious_hits:
        k = (hit["kind"], hit["value"])
        if k not in seen:
            seen.add(k)
            uniq_suspicious.append(hit)

    return {
        "parse": {
            "root_type": root.type,
            "has_error": root.has_error,
            "node_count": sum(1 for _ in _walk(root)),
        },
        "counts": {
            "chars": len(source_code),
            "lines": source_code.count("\n") + 1 if source_code else 0,
            "identifiers": sum(identifiers.values()),
            "unique_identifiers": len(identifiers),
            "calls": sum(callees.values()),
            "strings": len(string_literals),
        },
        "strings": {
            "max_length": max_string_len,
            "avg_length": round(avg_string_len, 2),
            "urls": urls[:10],
            "ip_urls": ip_urls[:10],
            "base64ish_count": len(base64ish),
            "long_hex_blob_count": long_hex_blobs,
        },
        "obfuscation": {
            "hex_escape_count": hex_escapes,
            "unicode_escape_count": unicode_escapes,
            "long_identifier_count": len(long_identifiers),
            "short_identifier_count": len(short_identifiers),
            "identifier_name_entropy": round(identifier_entropy, 3),
            "sample_long_identifiers": long_identifiers[:5],
        },
        "suspicious": {
            "hits": uniq_suspicious[:30],
            "callee_top": callees.most_common(15),
            "network_indicators": network_hits,
            "storage_indicators": storage_hits,
        },
        "dom_xss_signals": {
            "sink_hits": sorted(set(dom_sink_hits))[:20],
            "source_hits": sorted(set(dom_source_hits))[:20],
        },
    }


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())
