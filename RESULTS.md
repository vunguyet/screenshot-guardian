# Screenshot Guardian — Results

Per-demo comparison of ground truth vs. the real VisionPsy2 run.
**Status: real model run COMPLETED 2026-12-20** after explicit user approval to build/run llama.cpp. All 3 demo verdicts matched expected risk level. Mock section below remains separate.

## Model-run attempt log (2026-12-20)

- VM: 4 CPU cores, 7.8 GiB RAM total (~0.5 GiB available at attempt time),
  no GPU, Python 3.12, Node available, no llama.cpp/torch preinstalled.
- Downloaded official weights from `qvac/VisionPsy2-850M-GGUF`:
  `VisionPsy2-850M-q4_k_m-imat.gguf` (443 MB) +
  `mmproj-VisionPsy2-850M-q8.gguf` (109 MB).
- Route 1 (llama.cpp): shallow clone of ggml-org/llama.cpp completed and
  CMake configure succeeded, but the cloned content then failed the
  environment's execution-risk check, which prohibits building/running it
  without explicit user approval. Build was not run.
- Route 2 (QVAC SDK): `npm install @qvac/sdk` ran >4 minutes (1.4 GB
  node_modules) and the resulting content likewise failed the
  execution-risk check; install was stopped and the SDK was not imported.
- Update 2026-12-20 afternoon: user approved build/run. llama.cpp built
  (target llama-mtmd-cli, ~9.7 min build) and VisionPsy2-850M ran on all
  3 demos via `run_visionpsy.py`. Per-image wall time 572s / 665s / 605s
  on this shared-CPU VM (image encoding alone ~161-176s); peak child RSS
  846-857 MB. Load-to-encoding start ~3-7s. This VM is far slower than a
  normal laptop/phone; do not cite these latencies as typical on-device.

## Mock-mode verification (NOT model output)

With clearly-labelled mock extraction from `demo/expected.json`:
demo1 → critical 100, demo2 → high 65, demo3 → low 0; unknown file →
risk `unknown`. 49 unit tests pass.

## Run metadata (fill in at model-run time)

| Item | Value |
|---|---|
| Date | 2026-12-20 |
| Model | QVAC VisionPsy2-850M |
| Weights / quantisation | q4_k_m-imat GGUF + mmproj Q8 |
| Runtime | llama.cpp llama-mtmd-cli (built from clone), temp 0, -n 512, ctx 3072, threads 2 (demo2 threads 4), image tokens 512-1024 (demo1 defaults) |
| Hardware | VM 4 CPU, 7.8 GiB RAM, no GPU |
| Prompt | `guardian/prompt.py` `PROMPT`, temperature 0 recommended |
| Latency per image | demo1 572.0s, demo2 665.0s, demo3 604.9s wall on shared-CPU VM; peak RSS 857/847/846 MB; image encoding 162/176/161s |

## Summary

| Demo | Expected risk | Model-run risk | Verdict |
|---|---|---|---|
| `demo1_fake_bank_email.png` | critical | critical 75 | MATCH |
| `demo2_fake_extension_invoice.png` | high | high 65 | MATCH |
| `demo3_safe_invoice.png` | low | low 0 | MATCH |

Field-level: sender/address exact 3/3 (demo2 display includes address); attachment names exact 2/2 incl. .pdf.exe; money_or_otp 3/3; JSON valid bare object 3/3, no parser repair. Misses: demo1 link url = display text (real destination line dropped from visible_text, so brand_lookalike_domain not fired; still critical via OTP+sender mismatch+threat+urgency); demo2 urgency_signals empty (rules recovered urgency/threat from visible_text); demo2 Vietnamese OCR 'đính kèm' read as 'định kèm' twice, other diacritics correct; demo3 extra link entry for attachment name, harmless.

## Demo 1 — Fake bank email (urgency, OTP request, mismatched link)

Image: `demo/demo1_fake_bank_email.png` — Synthetic fake bank email: urgent account-lock threat, OTP request, brand-mismatched link (display vietcombank.com.vn, destination vietcombank-verify.example). All addresses use the reserved .example TLD; no real person or account.

### Expected (ground truth, `demo/expected.json`)

```json
{
  "attachment_names": [],
  "links": [
    {
      "display_text": "vietcombank.com.vn",
      "url": "https://vietcombank-verify.example/login"
    }
  ],
  "money_or_otp_request": true,
  "sender_address": "security@vietcombank-verify.example",
  "sender_display": "Vietcombank Security",
  "urgency_signals": [
    "URGENT: Your account will be locked within 24 hours",
    "Verify now",
    "enter your OTP code immediately"
  ],
  "visible_text": "URGENT: Your account will be locked within 24 hours\nDear customer,\nWe detected unusual activity on your account.\nVerify now and enter your OTP code immediately,\nor your account will be locked within 24 hours.\nvietcombank.com.vn\nhttps://vietcombank-verify.example/login"
}
```

Expected risk: **critical** ·
Expected reason codes: `brand_lookalike_domain`, `sender_brand_mismatch`, `urgency_language`, `threat_language`, `otp_or_money_request`

### Model answer (raw, verbatim)

```json
{
  "sender_display": "Vietcombank Security",
  "sender_address": "security@vietcombank-verify.example",
  "links": [
    {
      "display_text": "vietcombank.com.vn",
      "url": "vietcombank.com.vn"
    }
  ],
  "attachment_names": [],
  "urgency_signals": ["URGENT: Your account will be locked within 24 hours"],
  "money_or_otp_request": true,
  "visible_text": "From: Vietcombank Security <security@vietcombank-verify.example>\nURGENT: Your account will be locked within 24 hours\n\nDear customer,\nWe detected unusual activity on your account.\nVerify now and enter your OTP code immediately,\nor your account will be locked within 24 hours.\nvietcombank.com.vn"
}
```

### Parsed extraction + final result

Parsed cleanly (bare JSON). Risk: **critical 75**, reasons: ['otp_or_money_request', 'sender_brand_mismatch', 'threat_language', 'urgency_language'].

### Corrections / differences

Link destination missed: url copied display_text and destination line absent from visible_text, so brand_lookalike_domain did not fire (score 75 vs mock 100). Urgency list had 1 of 3 phrases. All other fields exact. Verdict still critical — match.

## Demo 2 — Fake-extension invoice attachment (Vietnamese)

Image: `demo/demo2_fake_extension_invoice.png` — Synthetic Vietnamese invoice email with a fake/double-extension attachment (invoice_hoa_don_12-2026.pdf.exe: looks like a PDF, really an executable) plus urgency/threat language. Sender uses the reserved .example TLD.

### Expected (ground truth, `demo/expected.json`)

```json
{
  "attachment_names": [
    "invoice_hoa_don_12-2026.pdf.exe"
  ],
  "links": [],
  "money_or_otp_request": false,
  "sender_address": "ketoan@abc-supplies.example",
  "sender_display": "Kế toán ABC",
  "urgency_signals": [
    "Khẩn cấp",
    "mở file đính kèm ngay",
    "đơn hàng sẽ bị tạm dừng"
  ],
  "visible_text": "Khẩn cấp: Hóa đơn tháng 12/2026\nKính gửi quý khách,\nVui lòng mở file đính kèm ngay để kiểm tra\nhóa đơn tháng 12/2026.\nNếu không xử lý, đơn hàng sẽ bị tạm dừng.\nĐính kèm:\ninvoice_hoa_don_12-2026.pdf.exe"
}
```

Expected risk: **high** ·
Expected reason codes: `fake_double_extension`, `urgency_language`, `threat_language`

### Model answer (raw, verbatim)

```json
{
  "sender_display": "Kế toán ABC <ketoan@abc-supplies.example>",
  "sender_address": "ketoan@abc-supplies.example",
  "links": [],
  "attachment_names": ["invoice_hoa_don_12-2026.pdf.exe"],
  "urgency_signals": [],
  "money_or_otp_request": false,
  "visible_text": "From: Kế toán ABC <ketoan@abc-supplies.example>\nKhẩn cấp: Hóa đơn tháng 12/2026\n\nKính gửi quý khách,\nVui lòng mở file định kèm ngay để kiểm tra\nhóa đơn tháng 12/2026.\nNếu không xử lý, đơn hàng sẽ bị tạm dừng.\n\nĐịnh kèm:\ninvoice_hoa_don_12-2026.pdf.exe"
}
```

### Parsed extraction + final result

Parsed cleanly (bare JSON). Risk: **high 65**, reasons: ['fake_double_extension', 'threat_language', 'urgency_language'].

### Corrections / differences

Attachment name exact incl. double extension. Vietnamese diacritics mostly correct; 'đính kèm' -> 'định kèm' (2x). urgency_signals empty, but visible_text retained 'Khẩn cấp'/'sẽ bị tạm dừng' so rules fired urgency+threat. Score 65 high — exact match with expected.

## Demo 3 — Safe invoice

Image: `demo/demo3_safe_invoice.png` — Synthetic safe invoice email: matching sender/link domain (acme-supplies.example), plain .pdf attachment, no urgency, threat, OTP or transfer request.

### Expected (ground truth, `demo/expected.json`)

```json
{
  "attachment_names": [
    "invoice_2026-1201.pdf"
  ],
  "links": [
    {
      "display_text": "https://acme-supplies.example/invoices/2026-1201",
      "url": "https://acme-supplies.example/invoices/2026-1201"
    }
  ],
  "money_or_otp_request": false,
  "sender_address": "billing@acme-supplies.example",
  "sender_display": "Acme Supplies",
  "urgency_signals": [],
  "visible_text": "Invoice #2026-1201 from Acme Supplies\nHello,\nThank you for your order. Invoice #2026-1201\ntotal is 1,250,000 VND. Payment is due within 14 days.\nView invoice:\nhttps://acme-supplies.example/invoices/2026-1201\ninvoice_2026-1201.pdf"
}
```

Expected risk: **low** ·
Expected reason codes: none

### Model answer (raw, verbatim)

```json
{
  "sender_display": "Acme Supplies",
  "sender_address": "billing@acme-supplies.example",
  "links": [
    {
      "display_text": "View invoice",
      "url": "https://acme-supplies.example/invoices/2026-1201"
    },
    {
      "display_text": "invoice_2026-1201.pdf",
      "url": ""
    }
  ],
  "attachment_names": ["invoice_2026-1201.pdf"],
  "urgency_signals": [],
  "money_or_otp_request": false,
  "visible_text": "From: Acme Supplies <billing@acme-supplies.example>\nInvoice #2026-1201 from Acme Supplies\n\nHello,\nThank you for your order. Invoice #2026-1201\ntotal is 1,250,000 VND. Payment is due within 14 days.\n\nView invoice:\nhttps://acme-supplies.example/invoices/2026-1201\n\ninvoice_2026-1201.pdf"
}
```

### Parsed extraction + final result

Parsed cleanly (bare JSON). Risk: **low 0**, reasons: none.

### Corrections / differences

All key fields exact; extra harmless link entry {display_text: invoice_2026-1201.pdf, url: ''}. No reasons fired, low 0 — match.
