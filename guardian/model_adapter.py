"""Model adapter: real VisionPsy2 when configured, labelled MOCK otherwise.

Real-model integration point (filled in once the model is run locally):

    SCREENSHOT_GUARDIAN_MODEL_CMD="python3 run_visionpsy.py --image {image}"

The command is executed without a shell. ``{image}`` is replaced with a
temporary file holding the uploaded image and ``{prompt}`` with the
extraction prompt from ``guardian.prompt`` (the prompt is also passed in the
``SCREENSHOT_GUARDIAN_PROMPT`` environment variable). The command must print
the model's raw text answer to stdout; it is parsed by
``guardian.prompt.parse_model_output``.

If no model command is configured, if ``SCREENSHOT_GUARDIAN_FORCE_MOCK=1``,
or if the model command fails, the adapter falls back to MOCK mode: it
returns the recorded-style ground-truth extraction for the bundled demo
files (``demo/expected.json``, keyed by demo filename) and says so in every
response (``"mode": "mock"`` plus a warning). Mock output is never
presented as real model output, and unknown files get an empty extraction
flagged as not analysed rather than a fake "safe" verdict.
"""

from __future__ import annotations

import copy
import json
import os
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .prompt import build_prompt, normalize_extraction, parse_model_output

MODEL_CMD_ENV = "SCREENSHOT_GUARDIAN_MODEL_CMD"
FORCE_MOCK_ENV = "SCREENSHOT_GUARDIAN_FORCE_MOCK"
MODEL_TIMEOUT_ENV = "SCREENSHOT_GUARDIAN_MODEL_TIMEOUT"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_PATH = PROJECT_ROOT / "demo" / "expected.json"

MOCK_WARNING = (
    "MOCK MODE: no VisionPsy2 model is configured, so this extraction is "
    "recorded demo data, NOT real model output."
)
MOCK_UNKNOWN_WARNING = (
    "MOCK MODE: no recorded demo extraction exists for this filename, so "
    "the image was NOT analysed. Configure a real model to analyse it."
)


def model_command() -> str:
    if os.environ.get(FORCE_MOCK_ENV, "").strip().lower() in {"1", "true", "yes"}:
        return ""
    return os.environ.get(MODEL_CMD_ENV, "").strip()


def current_mode() -> str:
    """Mode the next analysis will attempt: ``"model"`` or ``"mock"``."""
    return "model" if model_command() else "mock"


def _load_expected() -> dict[str, Any]:
    try:
        return json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def mock_extraction(filename: str) -> dict[str, Any] | None:
    """Recorded demo extraction for *filename*, or None if unknown.

    Matches the exact demo filename first, then a ``demo1``/``demo2``/
    ``demo3`` token anywhere in the name (so renamed copies still work in a
    live demo). Anything else returns None: mock mode must not invent an
    extraction for an image it has never seen.
    """
    expected = _load_expected()
    base = Path(filename or "").name
    entry = expected.get(base)
    if entry is None:
        lowered = base.lower()
        for key, value in expected.items():
            token = key.split("_", 1)[0].lower()  # e.g. "demo1"
            if token and token in lowered:
                entry = value
                break
    if not isinstance(entry, dict) or "extraction" not in entry:
        return None
    return normalize_extraction(copy.deepcopy(entry["extraction"]))


def _run_model(image_bytes: bytes, filename: str) -> dict[str, Any]:
    command = model_command()
    suffix = Path(filename or "image.png").suffix or ".png"
    prompt = build_prompt()
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as handle:
        handle.write(image_bytes)
        image_path = handle.name
    try:
        args = [
            arg.replace("{image}", image_path).replace("{prompt}", prompt)
            for arg in shlex.split(command)
        ]
        if not any(image_path in arg for arg in args):
            args.append(image_path)
        timeout = float(os.environ.get(MODEL_TIMEOUT_ENV, "180"))
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "SCREENSHOT_GUARDIAN_PROMPT": prompt},
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"model command exited {completed.returncode}: "
                f"{completed.stderr.strip()[:300]}"
            )
        return parse_model_output(completed.stdout)
    finally:
        try:
            os.unlink(image_path)
        except OSError:
            pass


def analyze_image(image_bytes: bytes, filename: str) -> dict[str, Any]:
    """Return ``{mode, extraction, warnings, mock_known}`` for an image."""
    warnings: list[str] = []
    if model_command():
        try:
            return {
                "mode": "model",
                "extraction": _run_model(image_bytes, filename),
                "warnings": warnings,
                "mock_known": None,
            }
        except Exception as exc:  # fall back, but never silently
            warnings.append(f"Model command failed ({exc}); fell back to MOCK mode.")
    extraction = mock_extraction(filename)
    if extraction is None:
        warnings.append(MOCK_UNKNOWN_WARNING)
        return {
            "mode": "mock",
            "extraction": normalize_extraction({}),
            "warnings": warnings,
            "mock_known": False,
        }
    warnings.append(MOCK_WARNING)
    return {
        "mode": "mock",
        "extraction": extraction,
        "warnings": warnings,
        "mock_known": True,
    }
