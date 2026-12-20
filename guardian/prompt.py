"""Prompt and robust parser for QVAC VisionPsy2 structured extraction.

The model only *reads* the screenshot. It does not decide whether the
message is a scam; that judgement is made by the local rule engine in
``guardian.rules`` so every warning can be explained and unit-tested.
"""

from __future__ import annotations

import ast
import json
import re
from typing import Any

EXTRACTION_FIELDS = (
    "sender_display",
    "sender_address",
    "links",
    "attachment_names",
    "urgency_signals",
    "money_or_otp_request",
    "visible_text",
)

JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "sender_display": {"type": "string"},
        "sender_address": {"type": "string"},
        "links": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "display_text": {"type": "string"},
                    "url": {"type": "string"},
                },
                "required": ["display_text", "url"],
            },
        },
        "attachment_names": {"type": "array", "items": {"type": "string"}},
        "urgency_signals": {"type": "array", "items": {"type": "string"}},
        "money_or_otp_request": {"type": "boolean"},
        "visible_text": {"type": "string"},
    },
    "required": list(EXTRACTION_FIELDS),
}

PROMPT = """\
You are an OCR and document-extraction engine. Look at the screenshot of an
email or message and extract only what is visibly written. Do not guess,
do not add information that is not in the image, and do not decide whether
the message is a scam.

Return ONLY one JSON object, with no markdown fences and no explanation,
in exactly this shape:

{
  "sender_display": "sender name as displayed, or empty string",
  "sender_address": "sender email address or account id as displayed, or empty string",
  "links": [
    {"display_text": "visible link text", "url": "actual URL if visible, otherwise the displayed address if it looks like a URL, otherwise empty string"}
  ],
  "attachment_names": ["exact attachment file names, preserving every dot, space and extension"],
  "urgency_signals": ["exact short phrases that pressure the reader to act quickly or threaten a consequence"],
  "money_or_otp_request": false,
  "visible_text": "transcription of the main visible text, line by line"
}

Rules:
- Copy sender, links, attachment names and urgency phrases exactly as shown,
  including Vietnamese diacritics. Preserve every extension in a file name,
  for example keep "invoice.pdf.exe" as "invoice.pdf.exe".
- If a link's real destination is visible (for example in a hover preview or
  status bar), put that destination in "url" and the visible label in
  "display_text". If only one form is visible, use it for both fields.
- "money_or_otp_request" is true only if the message asks the reader to
  enter, share or send an OTP / verification code, or to transfer or send
  money (including gift cards or crypto) to someone. A routine invoice
  total or due date by itself is false.
- Use an empty string, an empty list, or false when a field is not visible.
- Output valid JSON only.
"""


def build_prompt() -> str:
    """Return the extraction prompt sent to VisionPsy2."""
    return PROMPT


# --------------------------------------------------------------------------
# Parsing / coercion
# --------------------------------------------------------------------------

_TRUE_WORDS = {"true", "yes", "y", "1", "on"}
_FALSE_WORDS = {"false", "no", "n", "0", "off", ""}


def _coerce_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float, bool)):
        return str(value)
    # Lists/dicts in a string field: keep a readable rendering rather than crash.
    return json.dumps(value, ensure_ascii=False)


def _coerce_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = value.strip()
        return [value] if value else []
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            text = _coerce_str(item)
            if text:
                out.append(text)
        return out
    text = _coerce_str(value)
    return [text] if text else []


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
    return bool(value)


def _coerce_link(value: Any) -> dict[str, str] | None:
    if isinstance(value, str):
        url = value.strip()
        return {"display_text": "", "url": url} if url else None
    if isinstance(value, dict):
        display = _coerce_str(
            value.get("display_text", value.get("text", value.get("label", value.get("display", ""))))
        )
        url = _coerce_str(
            value.get("url", value.get("href", value.get("link", value.get("address", ""))))
        )
        if not display and not url:
            return None
        return {"display_text": display, "url": url}
    text = _coerce_str(value)
    return {"display_text": "", "url": text} if text else None


def _coerce_links(value: Any) -> list[dict[str, str]]:
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    out = []
    for item in value:
        link = _coerce_link(item)
        if link is not None:
            out.append(link)
    return out


def normalize_extraction(raw: Any) -> dict[str, Any]:
    """Validate/coerce a decoded model object into the extraction schema.

    Unknown fields are dropped, missing fields get empty defaults, and
    common type slips (``"true"`` for a boolean, a bare string where a list
    belongs, a link given as a plain URL string) are repaired.
    """
    if isinstance(raw, (list, tuple)):
        raw = next((item for item in raw if isinstance(item, dict)), None)
    if not isinstance(raw, dict):
        raise ValueError(f"extraction must be a JSON object, got {type(raw).__name__}")
    return {
        "sender_display": _coerce_str(raw.get("sender_display")),
        "sender_address": _coerce_str(raw.get("sender_address")),
        "links": _coerce_links(raw.get("links")),
        "attachment_names": _coerce_str_list(raw.get("attachment_names")),
        "urgency_signals": _coerce_str_list(raw.get("urgency_signals")),
        "money_or_otp_request": _coerce_bool(raw.get("money_or_otp_request")),
        "visible_text": _coerce_str(raw.get("visible_text")),
    }


def _candidate_objects(text: str):
    """Yield decoded JSON values found in *text*, most plausible first."""
    decoder = json.JSONDecoder()
    for match in re.finditer(r"[\{\[]", text):
        snippet = text[match.start():]
        try:
            value, _ = decoder.raw_decode(snippet)
            yield value
            continue
        except json.JSONDecodeError:
            pass
        # Repair a trailing comma before } or ] and retry once.
        repaired = re.sub(r",\s*([}\]])", r"\1", snippet)
        if repaired != snippet:
            try:
                value, _ = decoder.raw_decode(repaired)
                yield value
                continue
            except json.JSONDecodeError:
                pass
        # Last resort: Python-dict style output with single quotes.
        end = snippet.rfind("}")
        if end > 0:
            try:
                yield ast.literal_eval(snippet[: end + 1])
            except (ValueError, SyntaxError):
                pass


def parse_model_output(text: str | dict[str, Any]) -> dict[str, Any]:
    """Extract and normalize the JSON object from raw model output.

    Handles bare JSON, markdown-fenced JSON, and JSON surrounded by prose.
    Raises ``ValueError`` if no JSON object can be found.
    """
    if isinstance(text, dict):
        return normalize_extraction(text)
    if not isinstance(text, str) or not text.strip():
        raise ValueError("model output is empty; no JSON object found")
    cleaned = re.sub(r"```(?:json)?", "", text, flags=re.IGNORECASE)
    for candidate in _candidate_objects(cleaned):
        if isinstance(candidate, dict) or (
            isinstance(candidate, (list, tuple))
            and any(isinstance(item, dict) for item in candidate)
        ):
            return normalize_extraction(candidate)
    raise ValueError("no JSON object found in model output")
