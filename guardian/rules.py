"""Local, explainable scam-sign rule engine for Screenshot Guardian.

Input is the structured extraction produced by VisionPsy2 (see
``guardian.prompt``). Output is a risk score/level plus a list of reasons,
each carrying the exact evidence string that triggered it. No network, no
model: pure standard-library Python, so every rule is unit-testable.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Reference data
# --------------------------------------------------------------------------

# Bidirectional / invisible formatting controls that can make a file name
# *display* differently from its logical name (e.g. U+202E RIGHT-TO-LEFT
# OVERRIDE turning "invoice<RLO>gpj.exe" into something that looks like a
# harmless image/document name).
BIDI_CONTROLS: dict[str, str] = {
    "\u202a": "U+202A LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "U+202B RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "U+202C POP DIRECTIONAL FORMATTING",
    "\u202d": "U+202D LEFT-TO-RIGHT OVERRIDE",
    "\u202e": "U+202E RIGHT-TO-LEFT OVERRIDE",
    "\u2066": "U+2066 LEFT-TO-RIGHT ISOLATE",
    "\u2067": "U+2067 RIGHT-TO-LEFT ISOLATE",
    "\u2068": "U+2068 FIRST STRONG ISOLATE",
    "\u2069": "U+2069 POP DIRECTIONAL ISOLATE",
    "\u200e": "U+200E LEFT-TO-RIGHT MARK",
    "\u200f": "U+200F RIGHT-TO-LEFT MARK",
    "\u061c": "U+061C ARABIC LETTER MARK",
}

EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "com", "msi", "jar", "js", "jse", "vbs",
    "vbe", "ps1", "sh", "apk", "dmg", "hta", "lnk", "reg", "dll", "run",
}
DOCUMENT_EXTENSIONS = {
    "pdf", "txt", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg",
    "jpeg", "png", "gif", "csv", "zip", "rar", "rtf", "odt",
}

# brand token -> (display names to look for, official domains)
BRANDS: dict[str, tuple[list[str], list[str]]] = {
    "vietcombank": (["vietcombank"], ["vietcombank.com.vn", "vietcombank.com"]),
    "techcombank": (["techcombank"], ["techcombank.com.vn", "techcombank.com"]),
    "bidv": (["bidv"], ["bidv.com.vn"]),
    "mbbank": (["mbbank", "mb bank"], ["mbbank.com.vn"]),
    "agribank": (["agribank"], ["agribank.com.vn"]),
    "paypal": (["paypal"], ["paypal.com"]),
    "microsoft": (["microsoft"], ["microsoft.com", "live.com", "outlook.com"]),
    "apple": (["apple"], ["apple.com", "icloud.com"]),
    "google": (["google"], ["google.com", "gmail.com"]),
    "amazon": (["amazon"], ["amazon.com"]),
    "netflix": (["netflix"], ["netflix.com"]),
    "facebook": (["facebook"], ["facebook.com", "meta.com"]),
    "dhl": (["dhl"], ["dhl.com"]),
    "fedex": (["fedex"], ["fedex.com"]),
    "shopee": (["shopee"], ["shopee.vn", "shopee.com"]),
    "lazada": (["lazada"], ["lazada.vn", "lazada.com"]),
    "tiktok": (["tiktok"], ["tiktok.com"]),
}

# (phrase, category) — matched diacritic-insensitively, so the Vietnamese
# entries also match text typed without diacritics ("khan cap", ...).
URGENCY_PHRASES: list[tuple[str, str]] = [
    # English — urgency
    ("urgent", "urgency"),
    ("immediately", "urgency"),
    ("act now", "urgency"),
    ("verify now", "urgency"),
    ("within 24 hours", "urgency"),
    ("in 24 hours", "urgency"),
    ("limited time", "urgency"),
    ("expires today", "urgency"),
    ("final warning", "threat"),
    ("last chance", "urgency"),
    # English — threat
    ("account will be locked", "threat"),
    ("account will be suspended", "threat"),
    ("account will be closed", "threat"),
    ("will be locked", "threat"),
    ("will be suspended", "threat"),
    ("will be terminated", "threat"),
    ("legal action", "threat"),
    ("unusual activity", "threat"),
    # Vietnamese — urgency
    ("khẩn cấp", "urgency"),
    ("ngay lập tức", "urgency"),
    ("ngay hôm nay", "urgency"),
    ("trong vòng 24 giờ", "urgency"),
    ("trong 24 giờ", "urgency"),
    ("xác minh ngay", "urgency"),
    ("xử lý ngay", "urgency"),
    ("sắp hết hạn", "urgency"),
    ("cơ hội cuối", "urgency"),
    # Vietnamese — threat
    ("tài khoản sẽ bị khóa", "threat"),
    ("sẽ bị khóa", "threat"),
    ("khóa tài khoản", "threat"),
    ("sẽ bị tạm dừng", "threat"),
    ("sẽ bị đóng", "threat"),
    ("cảnh báo cuối cùng", "threat"),
    ("hoạt động bất thường", "threat"),
    ("truy cứu trách nhiệm", "threat"),
]

# Regexes (applied to diacritic-stripped lowercase text) for requests to
# hand over an OTP/code or to move money.
MONEY_OTP_PATTERNS: list[tuple[str, str]] = [
    (r"\b(enter|share|send|provide|give|tell|confirm with)\b[^.\n]{0,30}\b(otp|one[- ]time (password|code)|verification code|security code)\b", "asks for an OTP / verification code"),
    (r"\b(otp|one[- ]time (password|code)|verification code)\b[^.\n]{0,30}\b(enter|share|send|provide|confirm)\b", "asks for an OTP / verification code"),
    (r"\b(nhap|gui|cung cap|doc|cho biet)\b[^.\n]{0,30}\b(ma otp|otp|ma xac thuc|ma bao mat)\b", "asks for an OTP / verification code (VI)"),
    (r"\b(transfer|send|wire)\b[^.\n]{0,30}\b(money|funds|payment)\b", "asks to transfer money"),
    (r"\bchuyen (tien|khoan)\b", "asks to transfer money (VI)"),
    (r"\b(gift cards?|the qua tang)\b", "asks for gift cards"),
    (r"\b(send|transfer)\b[^.\n]{0,20}\b(bitcoin|crypto|usdt)\b", "asks to send crypto"),
]

RECOMMENDED_ACTIONS = {
    "low": "No strong scam signs were found. Still check the sender and links yourself before acting.",
    "medium": "Some warning signs were found. Verify through an official channel (app, hotline, known website) before clicking or replying.",
    "high": "Strong scam signs were found. Do not click links, open attachments, or share codes. Contact the organisation through an official channel.",
    "critical": "Very strong scam signs were found. Do not click, open, pay, or share any code. Report/delete the message and contact the organisation through an official channel.",
    "unknown": "This was not a real analysis, so no risk judgement can be made.",
}


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def strip_diacritics(text: str) -> str:
    """Lowercase *text* and remove diacritics (đ -> d) for keyword matching."""
    text = text.replace("đ", "d").replace("Đ", "D")
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn").lower()


def escape_controls(text: str) -> str:
    """Render bidi/invisible controls as <U+202E> so evidence cannot spoof the UI."""
    return "".join(f"<{BIDI_CONTROLS[ch].split()[0]}>" if ch in BIDI_CONTROLS else ch for ch in text)


def extract_domain(value: str) -> str:
    """Domain of a URL or email address, lowercased, without port/www."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    if "@" in value and "://" not in value:
        value = value.rsplit("@", 1)[-1]
    if "://" in value:
        host = urlparse(value).hostname or ""
    else:
        host = value.split("/")[0].split("?")[0].split("#")[0]
    host = host.split(":")[0].strip().strip(".")
    return host[4:] if host.startswith("www.") else host


def _is_official(domain: str, official_domains: list[str]) -> bool:
    return any(domain == official or domain.endswith("." + official) for official in official_domains)


def _brands_in(text: str) -> list[str]:
    lowered = f" {strip_diacritics(text)} "
    found = []
    for token, (names, _domains) in BRANDS.items():
        for name in names:
            if re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", lowered):
                found.append(token)
                break
    return found


def _reason(code: str, points: int, title: str, evidence: str, explanation: str) -> dict[str, Any]:
    severity = "high" if points >= 30 else "medium" if points >= 15 else "low"
    return {
        "code": code,
        "severity": severity,
        "points": points,
        "title": title,
        "evidence": evidence,
        "explanation": explanation,
    }


# --------------------------------------------------------------------------
# Individual rules
# --------------------------------------------------------------------------

def _check_bidi(extraction: dict[str, Any]) -> list[dict[str, Any]]:
    reasons = []
    fields: list[tuple[str, str]] = [
        ("attachment name", name) for name in extraction.get("attachment_names", [])
    ]
    fields.append(("sender display name", extraction.get("sender_display", "")))
    for link in extraction.get("links", []):
        fields.append(("link text", link.get("display_text", "")))
        fields.append(("link URL", link.get("url", "")))
    for field, value in fields:
        controls = sorted({BIDI_CONTROLS[ch] for ch in value if ch in BIDI_CONTROLS})
        if controls:
            reasons.append(_reason(
                "bidi_control_characters", 40,
                "Hidden direction-control characters",
                f"{field}: {escape_controls(value)} ({', '.join(controls)})",
                "Bidirectional control characters can make a name display as a "
                "different, harmless-looking name. Treat the file/link as hostile.",
            ))
    return reasons


def _check_attachments(extraction: dict[str, Any]) -> list[dict[str, Any]]:
    reasons = []
    for name in extraction.get("attachment_names", []):
        clean = "".join(ch for ch in name if ch not in BIDI_CONTROLS).strip()
        parts = [part.strip().lower() for part in clean.split(".")]
        extensions = [part for part in parts[1:] if part]
        if not extensions:
            continue
        final = extensions[-1]
        earlier_docs = [ext for ext in extensions[:-1] if ext in DOCUMENT_EXTENSIONS]
        # e.g. "invoice.pdf          .exe" — padding pushes the real extension away.
        padded = bool(re.search(r"\.\w{2,5}\s{3,}\.\w{2,5}\s*$", clean))
        if final in EXECUTABLE_EXTENSIONS and (earlier_docs or padded or len(extensions) >= 2):
            reasons.append(_reason(
                "fake_double_extension", 40,
                "Fake / double file extension",
                f"attachment: {escape_controls(name)}",
                f"The name looks like a document (.{earlier_docs[0] if earlier_docs else extensions[0]}) "
                f"but the real final extension is .{final}, an executable. Do not open it.",
            ))
        elif final in EXECUTABLE_EXTENSIONS:
            reasons.append(_reason(
                "executable_attachment", 25,
                "Executable attachment",
                f"attachment: {escape_controls(name)}",
                f"Legitimate invoices/documents are not sent as .{final} programs. Do not run it.",
            ))
    return reasons


def _check_links(extraction: dict[str, Any]) -> list[dict[str, Any]]:
    reasons = []
    for link in extraction.get("links", []):
        display = link.get("display_text", "")
        url = link.get("url", "")
        domain = extract_domain(url)
        if not domain:
            continue
        # Display text itself looks like a domain that differs from the target.
        display_domain = extract_domain(display) if re.search(r"\.[a-z]{2,}(/|$)", display.strip().lower()) else ""
        flagged = False
        for token in _brands_in(display):
            official = BRANDS[token][1]
            if _is_official(domain, official):
                continue
            lookalike = token in re.sub(r"[^a-z0-9]", "", domain)
            reasons.append(_reason(
                "brand_lookalike_domain" if lookalike else "brand_mismatched_link",
                35,
                "Link pretends to be a known brand",
                f"link text: {display!r} -> {url} (domain: {domain})",
                f"The link presents itself as {token} but goes to {domain}, "
                f"which is not an official {token} domain ({', '.join(official)}).",
            ))
            flagged = True
            break
        if not flagged and display_domain and display_domain != domain and not _is_official(domain, [display_domain]):
            reasons.append(_reason(
                "link_text_target_mismatch", 30,
                "Link text does not match its destination",
                f"link text: {display!r} -> {url} (domain: {domain})",
                f"The visible address is {display_domain} but the link actually goes to {domain}.",
            ))
    return reasons


def _check_sender(extraction: dict[str, Any]) -> list[dict[str, Any]]:
    display = extraction.get("sender_display", "")
    domain = extract_domain(extraction.get("sender_address", ""))
    if not display or not domain:
        return []
    reasons = []
    for token in _brands_in(display):
        official = BRANDS[token][1]
        if not _is_official(domain, official):
            reasons.append(_reason(
                "sender_brand_mismatch", 20,
                "Sender name does not match sender domain",
                f"sender: {display!r} <{extraction.get('sender_address', '')}> (domain: {domain})",
                f"The sender claims to be {token} but the address domain {domain} "
                f"is not an official {token} domain ({', '.join(official)}).",
            ))
    return reasons


def _check_urgency(extraction: dict[str, Any]) -> list[dict[str, Any]]:
    haystack = strip_diacritics(
        "\n".join([*extraction.get("urgency_signals", []), extraction.get("visible_text", "")])
    )
    matched: list[tuple[str, str]] = []
    # Longest phrases first so "account will be locked" wins over "will be locked".
    for phrase, category in sorted(URGENCY_PHRASES, key=lambda item: -len(item[0])):
        needle = strip_diacritics(phrase)
        if needle in haystack and not any(needle in strip_diacritics(done) for done, _ in matched):
            matched.append((phrase, category))
    reasons = []
    urgency_hits = [phrase for phrase, cat in matched if cat == "urgency"]
    threat_hits = [phrase for phrase, cat in matched if cat == "threat"]
    if urgency_hits:
        reasons.append(_reason(
            "urgency_language", 10,
            "Pressure to act immediately",
            "; ".join(repr(hit) for hit in urgency_hits[:4]),
            "Scam messages rush the reader so there is no time to check. "
            "Legitimate organisations let you verify through official channels.",
        ))
    if threat_hits:
        reasons.append(_reason(
            "threat_language", 15,
            "Threat of account loss or penalty",
            "; ".join(repr(hit) for hit in threat_hits[:4]),
            "Threats of locking/closing an account are used to panic the reader into complying.",
        ))
    return reasons


def _check_money_otp(extraction: dict[str, Any]) -> list[dict[str, Any]]:
    haystack = strip_diacritics(extraction.get("visible_text", ""))
    evidence = []
    for pattern, label in MONEY_OTP_PATTERNS:
        match = re.search(pattern, haystack)
        if match:
            evidence.append(f"{label}: {match.group(0)!r}")
    if extraction.get("money_or_otp_request"):
        evidence.insert(0, "model extraction: money_or_otp_request=true")
    if not evidence:
        return []
    return [_reason(
        "otp_or_money_request", 30,
        "Asks for an OTP code or money transfer",
        "; ".join(evidence[:3]),
        "Never share OTP/verification codes or transfer money because a message "
        "asked you to. Banks do not ask for OTP codes by email or message.",
    )]


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def analyze(extraction: dict[str, Any]) -> dict[str, Any]:
    """Score an extraction. Returns risk score/level, reasons, and advice."""
    reasons: list[dict[str, Any]] = []
    reasons += _check_bidi(extraction)
    reasons += _check_attachments(extraction)
    reasons += _check_links(extraction)
    reasons += _check_sender(extraction)
    reasons += _check_urgency(extraction)
    reasons += _check_money_otp(extraction)

    score = min(100, sum(reason["points"] for reason in reasons))
    if score >= 75:
        level = "critical"
    elif score >= 50:
        level = "high"
    elif score >= 25:
        level = "medium"
    else:
        level = "low"
    reasons.sort(key=lambda reason: -reason["points"])
    return {
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "recommended_action": RECOMMENDED_ACTIONS[level],
    }
