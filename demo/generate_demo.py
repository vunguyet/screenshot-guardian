#!/usr/bin/env python3
"""Generate the 3 synthetic demo screenshots (PIL; the only PIL user here).

    python3 demo/generate_demo.py

All names, addresses and amounts are invented; every domain uses the
reserved ``.example`` TLD. Ground-truth extraction for each image lives in
``demo/expected.json`` and must be kept in sync with the text drawn here.
Fonts: Noto Sans (good Vietnamese diacritics) with DejaVu Sans fallback.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
WIDTH, HEIGHT = 1200, 700

FONT_CANDIDATES = [
    ("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
     "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
]

INK = (24, 28, 36)
MUTED = (96, 104, 116)
ACCENT = (29, 78, 216)
HEADER_BG = (241, 245, 249)
CHIP_BG = (254, 243, 199)
CHIP_BORDER = (217, 119, 6)
STATUS_BG = (31, 41, 55)


def _fonts() -> tuple[ImageFont.FreeTypeFont, ...]:
    for regular, bold in FONT_CANDIDATES:
        if Path(regular).exists() and Path(bold).exists():
            return (
                ImageFont.truetype(regular, 27),
                ImageFont.truetype(bold, 30),
                ImageFont.truetype(regular, 24),
                ImageFont.truetype(bold, 27),
                ImageFont.truetype(regular, 22),
            )
    default = ImageFont.load_default()
    return (default,) * 5  # type: ignore[return-value]


BODY, SUBJECT, META, BOLD, SMALL = _fonts()


def draw_email(*, sender: str, subject: str, body_lines: list[str],
               link_line: str | None = None, attachment: str | None = None,
               status_bar: str | None = None) -> Image.Image:
    """Draw a simple, OCR-friendly email-client screenshot."""
    image = Image.new("RGB", (WIDTH, HEIGHT), "white")
    draw = ImageDraw.Draw(image)

    # Window chrome + header block
    draw.rectangle([0, 0, WIDTH, 54], fill=HEADER_BG)
    for i, colour in enumerate([(239, 68, 68), (245, 158, 11), (34, 197, 94)]):
        x = 28 + i * 34
        draw.ellipse([x, 17, x + 20, 37], fill=colour)
    draw.text((150, 13), "Inbox", font=META, fill=MUTED)

    y = 84
    draw.text((56, y), f"From: {sender}", font=META, fill=MUTED)
    y += 46
    draw.text((56, y), subject, font=SUBJECT, fill=INK)
    y += 58
    draw.line([56, y, WIDTH - 56, y], fill=(203, 213, 225), width=2)
    y += 36

    for line in body_lines:
        draw.text((56, y), line, font=BODY, fill=INK)
        y += 44

    if link_line:
        y += 14
        draw.text((56, y), link_line, font=BODY, fill=ACCENT)
        width = draw.textlength(link_line, font=BODY)
        draw.line([56, y + 36, 56 + width, y + 36], fill=ACCENT, width=2)
        y += 64

    if attachment:
        y += 18
        label = attachment
        width = draw.textlength(label, font=BOLD) + 48
        draw.rounded_rectangle([56, y, 56 + width, y + 58], radius=10,
                               fill=CHIP_BG, outline=CHIP_BORDER, width=2)
        draw.text((80, y + 13), label, font=BOLD, fill=INK)
        y += 84

    if status_bar:
        draw.rectangle([0, HEIGHT - 48, WIDTH, HEIGHT], fill=STATUS_BG)
        draw.text((20, HEIGHT - 38), status_bar, font=SMALL, fill=(229, 231, 235))
    return image


def main() -> None:
    demos = {
        "demo1_fake_bank_email.png": draw_email(
            sender="Vietcombank Security <security@vietcombank-verify.example>",
            subject="URGENT: Your account will be locked within 24 hours",
            body_lines=[
                "Dear customer,",
                "We detected unusual activity on your account.",
                "Verify now and enter your OTP code immediately,",
                "or your account will be locked within 24 hours.",
            ],
            link_line="vietcombank.com.vn",
            # Hover-preview / status bar revealing the real destination.
            status_bar="https://vietcombank-verify.example/login",
        ),
        "demo2_fake_extension_invoice.png": draw_email(
            sender="Kế toán ABC <ketoan@abc-supplies.example>",
            subject="Khẩn cấp: Hóa đơn tháng 12/2026",
            body_lines=[
                "Kính gửi quý khách,",
                "Vui lòng mở file đính kèm ngay để kiểm tra",
                "hóa đơn tháng 12/2026.",
                "Nếu không xử lý, đơn hàng sẽ bị tạm dừng.",
                "",
                "Đính kèm:",
            ],
            attachment="invoice_hoa_don_12-2026.pdf.exe",
        ),
        "demo3_safe_invoice.png": draw_email(
            sender="Acme Supplies <billing@acme-supplies.example>",
            subject="Invoice #2026-1201 from Acme Supplies",
            body_lines=[
                "Hello,",
                "Thank you for your order. Invoice #2026-1201",
                "total is 1,250,000 VND. Payment is due within 14 days.",
                "",
                "View invoice:",
            ],
            link_line="https://acme-supplies.example/invoices/2026-1201",
            attachment="invoice_2026-1201.pdf",
        ),
    }
    for name, image in demos.items():
        path = HERE / name
        image.save(path, format="PNG")
        print(f"wrote {path} ({image.width}x{image.height})")


if __name__ == "__main__":
    main()
