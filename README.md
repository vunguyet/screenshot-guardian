# Screenshot Guardian

**On-device scam-sign warnings for suspicious email/message screenshots.**
Built for the VisionPsy Hackathon (Everyday apps track) around QVAC
VisionPsy2.

You drop a screenshot of a suspicious email or message into a local web
page. VisionPsy2, running on your own machine, reads the screenshot and
returns structured JSON (sender, links, attachment names, urgency phrases,
OTP/money requests, visible text). A small local rule engine then flags
known scam signs and explains each one with the exact evidence:

- fake / double file extensions (`invoice.pdf.exe`) and executable attachments;
- bidirectional control characters (U+202E etc.) that disguise a file name;
- brand-mismatched links (link presents as a bank/brand, domain is not official)
  and link text that differs from its real destination;
- sender display name that does not match the sender domain;
- urgency / threat language in English and Vietnamese (diacritic-insensitive);
- requests to share an OTP/verification code or transfer money.

The model only *reads*; the rule engine *judges*. That split keeps every
warning explainable and unit-testable, and means a model hallucination
cannot silently invent a verdict — it can only feed (or miss) evidence.

![demo](demo/demo1_fake_bank_email.png)

## Quick start

No pip installs are needed for the app itself (Python 3.10+ standard
library only).

```bash
cd screenshot-guardian
python3 app.py            # http://127.0.0.1:8765
```

Open the page, drag in a screenshot, or click one of the three synthetic
demo buttons. Run the tests with:

```bash
python3 -m unittest discover -s tests -v
```

Regenerate the synthetic demo images (the only step that needs Pillow):

```bash
python3 demo/generate_demo.py
```

### Mock mode (no model configured)

Until a real model command is configured (below), the app runs in a
**clearly labelled MOCK mode**: a banner in the UI, `"mode": "mock"` and a
warning in every JSON response. Mock mode returns the recorded-style
ground-truth extraction for the three bundled demo files only (keyed by
demo filename, from `demo/expected.json`). For any other file it returns
an empty extraction with risk level `unknown` — it never invents an
extraction or a "safe" verdict for an image it has not seen, and mock
output is never presented as real model output.

## Real model setup

<!-- Real run completed 2026-12-20 on the build VM; see RESULTS.md. -->
| Item | Value |
|---|---|
| Model | QVAC VisionPsy2-850M |
| Weights / quantisation | GGUF q4_k_m-imat (443 MB) + mmproj Q8 (109 MB), from `qvac/VisionPsy2-850M-GGUF` |
| Runtime | llama.cpp `llama-mtmd-cli` via `run_visionpsy.py` — real run 2026-12-20, see RESULTS.md |
| Hardware / latency | Build VM 4 CPU / 7.8 GiB RAM; ~10 min/image on that shared-CPU VM (not representative of a normal laptop/phone), peak RSS ~850 MB — see RESULTS.md |

The app talks to the model through one environment variable. Point it at
any command that takes the image path, reads the prompt, and prints the
model's raw text answer to stdout:

```bash
SCREENSHOT_GUARDIAN_MODEL_CMD="python3 run_visionpsy.py --image {image}" \
  python3 app.py
```

`{image}` is replaced with a temporary file holding the uploaded image,
`{prompt}` with the extraction prompt (also passed as the
`SCREENSHOT_GUARDIAN_PROMPT` environment variable). The command is executed
without a shell; its stdout is parsed by the robust parser in
`guardian/prompt.py`. If the command fails, the app falls back to labelled
mock mode with a visible warning instead of failing silently.
`SCREENSHOT_GUARDIAN_FORCE_MOCK=1` forces mock mode for demos.

## Architecture

```
screenshot ──▶ local web UI (static/index.html, drag & drop)
             └─▶ POST /analyze            (app.py, stdlib http.server)
                   └─▶ guardian/model_adapter.py
                         ├─ real: VisionPsy2 command ─▶ raw text
                         └─ mock: demo/expected.json (labelled)
                   └─▶ guardian/prompt.py  parse + validate/coerce JSON
                   └─▶ guardian/rules.py   score, level, reasons + evidence
             ◀── risk level, reasons, extracted JSON
```

| Path | What it is |
|---|---|
| `app.py` | Local server: `GET /`, `GET /health`, `GET /demo/<name>`, `POST /analyze` (raw image bytes + `X-Filename` header, or JSON with `image_base64`). Binds to `127.0.0.1`, 10 MiB cap, stores nothing. |
| `static/index.html` | Single-page UI, no external assets (works offline). Evidence is rendered with `textContent`, never `innerHTML`, so a hostile screenshot cannot inject markup. |
| `guardian/prompt.py` | VisionPsy2 extraction prompt + JSON schema + robust parser (fenced/prose-wrapped JSON, type coercion, trailing-comma and single-quote repair). |
| `guardian/rules.py` | Rule engine: bidi controls, fake/double extensions, brand/link/sender mismatch, EN+VI urgency/threat, OTP/money requests. Score 0–100 → low / medium / high / critical. |
| `guardian/model_adapter.py` | Real-model command integration + labelled mock fallback. |
| `demo/` | 3 synthetic screenshots (fake bank email; Vietnamese fake-extension invoice; safe invoice), `expected.json` ground truth, `generate_demo.py`. |
| `tests/` | `unittest` suite for parser, every rule, mock adapter, demo expectations and the HTTP endpoint. |
| `RESULTS.md` | Per-demo expected vs. actual model output and corrections. |

## Prompt

The model is asked to extract only what is visible and to return JSON only
(temperature 0 recommended). Full text, kept in sync with
`guardian/prompt.py`:

<details>
<summary>Extraction prompt</summary>

```text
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
```

</details>

Extraction schema: `sender_display`, `sender_address`,
`links[{display_text, url}]`, `attachment_names[]`, `urgency_signals[]`,
`money_or_otp_request` (boolean), `visible_text`.

## Demo data

All demo content is synthetic: invented names and amounts, and every
domain uses the reserved `.example` TLD. No real email, person, or account
is shown. Expected outcomes (ground truth in `demo/expected.json`):

| Demo | Expected | Why |
|---|---|---|
| `demo1_fake_bank_email.png` | **critical** | Brand-lookalike link + sender mismatch, lock threat, OTP request |
| `demo2_fake_extension_invoice.png` | **high** | `invoice_hoa_don_12-2026.pdf.exe` double extension, Vietnamese urgency/threat |
| `demo3_safe_invoice.png` | **low** | Matching domains, plain `.pdf`, no pressure or code/money request |

## Privacy / offline

The screenshot never leaves the machine: the server binds to localhost,
keeps the image in memory (a short-lived temp file only when invoking the
model command), writes no logs of image content, and the UI loads no
external assets. Once the model weights are downloaded, the whole flow
works with the network off — which is the point for a tool people would
use on their most sensitive screenshots.

## Limitations & disclaimer

Screenshot Guardian is a **warning assistant, not an absolute scam
detector**. It flags the known signs listed above and explains them; a
"low" result is not a guarantee of safety, and a flagged message is not
proof of fraud. OCR can misread small text, a link's real destination is
only checkable when it is visible in the screenshot (e.g. hover preview),
and a bidi-disguised file name can only be flagged if the logical name —
not just its spoofed display form — reaches the extractor. The final
decision is always the user's: verify through official channels (the
bank's app, hotline, or a website you typed yourself) before clicking,
opening, paying, or sharing any code.
