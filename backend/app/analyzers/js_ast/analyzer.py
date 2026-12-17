"""Rule-based + heuristic scoring for malicious JavaScript (transparent, auditable).

This is the MVP "engine" (RULE-ONLY mode). ML/LLM modes plug in later via the same interface.
Labels: Benign / Malicious / Unknown
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.analyzers.js_ast.parser import extract_features


@dataclass
class AnalysisResult:
    verdict: str
    risk_score: float
    confidence: float
    reasons: list[dict[str, Any]]
    features: dict[str, Any]
    evidence: dict[str, Any]


def analyze_malicious_js(source_code: str) -> AnalysisResult:
    features = extract_features(source_code)
    score = 0.0
    reasons: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {"matched_rules": []}

    parse = features["parse"]
    counts = features["counts"]
    strings = features["strings"]
    obf = features["obfuscation"]
    susp = features["suspicious"]

    def add(points: float, rule: str, message: str, severity: str, data: dict[str, Any] | None = None) -> None:
        nonlocal score
        score += points
        item = {
            "rule": rule,
            "message": message,
            "severity": severity,
            "points": points,
        }
        if data:
            item["data"] = data
        reasons.append(item)
        evidence["matched_rules"].append(rule)

    # 1) Hard/strong indicators
    hit_values = {h["value"] for h in susp["hits"]}
    hit_kinds = {h["kind"] for h in susp["hits"]}

    if "eval" in hit_values or any(h["value"].endswith(".eval") for h in susp["hits"]):
        add(25, "JS_EVAL", "Penggunaan eval() terdeteksi (eksekusi kode dinamis).", "high", {"hits": [h for h in susp["hits"] if h["value"] == "eval" or h["value"].endswith(".eval")]})
    if "Function" in hit_values:
        add(20, "JS_FUNCTION_CTOR", "Penggunaan Function constructor terdeteksi (eksekusi kode dinamis).", "high")
    if "document.write" in hit_values or "document.writeln" in hit_values:
        add(15, "JS_DOCUMENT_WRITE", "Pemanggilan document.write/writeln terdeteksi (injeksi DOM/script).", "medium")
    if "atob" in hit_values or "unescape" in hit_values or "decodeURIComponent" in hit_values:
        add(10, "JS_DECODE", "Fungsi decode/obfuscation (atob/unescape/decodeURIComponent) terdeteksi.", "medium")
    if "setTimeout" in hit_values or "setInterval" in hit_values:
        # mild by itself
        add(5, "JS_TIMER", "Penggunaan timer (setTimeout/setInterval) terdeteksi.", "low")

    # 2) Obfuscation signals
    if obf["hex_escape_count"] >= 8:
        add(15, "JS_HEX_ESCAPES", "Banyak escape hex (\\xNN) terdeteksi (indikasi obfuscation).", "medium", {"count": obf["hex_escape_count"]})
    if obf["unicode_escape_count"] >= 8:
        add(10, "JS_UNICODE_ESCAPES", "Banyak escape unicode (\\uNNNN) terdeteksi.", "medium", {"count": obf["unicode_escape_count"]})
    if strings["base64ish_count"] > 0:
        add(min(20, 10 + 5 * strings["base64ish_count"]), "JS_BASE64_BLOB", "String mirip base64 panjang terdeteksi.", "medium", {"count": strings["base64ish_count"]})
    if strings["long_hex_blob_count"] > 0:
        add(10, "JS_HEX_BLOB", "Blob hex panjang terdeteksi.", "medium", {"count": strings["long_hex_blob_count"]})
    if strings["max_length"] >= 500:
        add(10, "JS_LONG_STRING", "String sangat panjang terdeteksi (sering dipakai untuk payload/obfuscation).", "medium", {"max_length": strings["max_length"]})
    if obf["long_identifier_count"] >= 10 or obf["identifier_name_entropy"] >= 4.2:
        add(10, "JS_OBFUSCATED_IDENTIFIERS", "Pola identifier mengarah ke obfuscation (panjang/entropi tinggi).", "low", {"long_identifier_count": obf["long_identifier_count"], "entropy": obf["identifier_name_entropy"]})

    # 3) Network / exfil indicators
    if strings["ip_urls"]:
        add(15, "JS_IP_URL", "URL dengan alamat IP langsung terdeteksi.", "high", {"ip_urls": strings["ip_urls"]})
    elif strings["urls"]:
        add(3, "JS_URL_PRESENT", "Literal URL ditemukan di dalam skrip.", "low", {"url_count": len(strings["urls"])})

    if susp["network_indicators"]:
        add(8, "JS_NETWORK_API", "API jaringan terdeteksi (fetch/XHR/WebSocket/navigator).", "medium", {"apis": susp["network_indicators"]})
    if susp["storage_indicators"]:
        add(5, "JS_STORAGE_API", "Akses storage/browser state terdeteksi.", "low", {"apis": susp["storage_indicators"]})

    # 4) Suspicious combos (raise confidence)
    combo_bonus = 0
    if ("dynamic_code_execution" in hit_kinds or "JS_EVAL" in evidence["matched_rules"]) and (strings["base64ish_count"] > 0 or obf["hex_escape_count"] >= 8 or obf["unicode_escape_count"] >= 8):
        combo_bonus += 15
        reasons.append({"rule": "JS_COMBO_EXEC_OBFUSCATION", "message": "Kombinasi eksekusi dinamis + obfuscation terdeteksi.", "severity": "high", "points": 15})
        evidence["matched_rules"].append("JS_COMBO_EXEC_OBFUSCATION")
    if susp["network_indicators"] and ("dynamic_code_execution" in hit_kinds or strings["base64ish_count"] > 0):
        combo_bonus += 10
        reasons.append({"rule": "JS_COMBO_NETWORK_PAYLOAD", "message": "Kombinasi indikator jaringan + payload/eksekusi dinamis.", "severity": "high", "points": 10})
        evidence["matched_rules"].append("JS_COMBO_NETWORK_PAYLOAD")
    score += combo_bonus

    # 5) Parse/structure sanity
    if parse["has_error"]:
        add(5, "JS_PARSE_ERROR", "Parser menemukan error sintaks; hasil analisis bisa tidak lengkap.", "low")

    # Cap and normalize
    score = max(0.0, min(100.0, round(score, 2)))

    # Verdict mapping (conservative)
    if score >= 60:
        verdict = "Malicious"
    elif score >= 25:
        verdict = "Unknown"
    else:
        verdict = "Benign"

    confidence = _confidence(score, reasons, parse["has_error"], counts["chars"])
    if parse["has_error"] and verdict == "Malicious" and score < 75:
        # be honest when parse is broken
        verdict = "Unknown"
        reasons.append({
            "rule": "JS_VERDICT_DOWNGRADED_PARSE_ERROR",
            "message": "Label diturunkan ke Unknown karena parse error membuat bukti tidak lengkap.",
            "severity": "info",
            "points": 0,
        })

    if not reasons:
        reasons.append({
            "rule": "JS_NO_STRONG_INDICATOR",
            "message": "Tidak ditemukan indikator berbahaya yang kuat pada analisis statis ini.",
            "severity": "info",
            "points": 0,
        })

    evidence["summary"] = {
        "rule_count": len([r for r in reasons if r.get("points", 0) > 0]),
        "has_parse_error": parse["has_error"],
    }

    return AnalysisResult(
        verdict=verdict,
        risk_score=score,
        confidence=confidence,
        reasons=reasons,
        features=features,
        evidence=evidence,
    )


def _confidence(score: float, reasons: list[dict[str, Any]], has_parse_error: bool, n_chars: int) -> float:
    # Simple calibrated-ish confidence: distance from decision boundaries + evidence count.
    boundary_dist = min(abs(score - 25), abs(score - 60)) / 60.0
    evidence_count = len([r for r in reasons if r.get("points", 0) > 0])
    evidence_factor = min(1.0, evidence_count / 6.0)
    size_factor = min(1.0, n_chars / 500.0)  # very short snippets => less confident
    conf = 0.45 + 0.35 * boundary_dist + 0.20 * evidence_factor
    conf *= (0.6 + 0.4 * size_factor)
    if has_parse_error:
        conf *= 0.75
    return round(max(0.30, min(0.99, conf)), 3)
