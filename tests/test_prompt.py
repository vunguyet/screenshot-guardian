import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guardian.prompt import (  # noqa: E402
    EXTRACTION_FIELDS,
    JSON_SCHEMA,
    build_prompt,
    normalize_extraction,
    parse_model_output,
)

VALID = {
    "sender_display": "Vietcombank Security",
    "sender_address": "security@vietcombank-verify.example",
    "links": [{"display_text": "vietcombank.com.vn",
               "url": "https://vietcombank-verify.example/login"}],
    "attachment_names": ["invoice.pdf.exe"],
    "urgency_signals": ["URGENT"],
    "money_or_otp_request": True,
    "visible_text": "URGENT",
}


class PromptTests(unittest.TestCase):
    def test_prompt_names_every_field(self):
        prompt = build_prompt()
        for field in EXTRACTION_FIELDS:
            self.assertIn(field, prompt)

    def test_schema_covers_every_field(self):
        self.assertEqual(set(JSON_SCHEMA["properties"]), set(EXTRACTION_FIELDS))
        self.assertEqual(set(JSON_SCHEMA["required"]), set(EXTRACTION_FIELDS))


class ParserTests(unittest.TestCase):
    def test_bare_json(self):
        self.assertEqual(parse_model_output(json.dumps(VALID)), VALID)

    def test_markdown_fenced_json(self):
        text = "```json\n" + json.dumps(VALID) + "\n```"
        self.assertEqual(parse_model_output(text), VALID)

    def test_json_surrounded_by_prose(self):
        text = "Here is the extraction:\n" + json.dumps(VALID) + "\nHope that helps!"
        self.assertEqual(parse_model_output(text), VALID)

    def test_trailing_comma_repaired(self):
        self.assertEqual(parse_model_output('{"sender_display": "A",}'),
                         normalize_extraction({"sender_display": "A"}))

    def test_single_quoted_dict(self):
        result = parse_model_output("{'sender_display': 'A', 'money_or_otp_request': True}")
        self.assertEqual(result["sender_display"], "A")
        self.assertIs(result["money_or_otp_request"], True)

    def test_missing_fields_get_defaults(self):
        result = parse_model_output("{}")
        self.assertEqual(result, {
            "sender_display": "", "sender_address": "", "links": [],
            "attachment_names": [], "urgency_signals": [],
            "money_or_otp_request": False, "visible_text": "",
        })

    def test_unknown_fields_dropped(self):
        result = parse_model_output('{"sender_display": "A", "is_scam": true}')
        self.assertNotIn("is_scam", result)

    def test_bool_coercion(self):
        for raw, expected in [("true", True), ("yes", True), ("1", True),
                              ("false", False), ("no", False), (0, False), (1, True)]:
            with self.subTest(raw=raw):
                result = normalize_extraction({"money_or_otp_request": raw})
                self.assertIs(result["money_or_otp_request"], expected)

    def test_string_where_list_belongs(self):
        result = normalize_extraction({"attachment_names": "invoice.pdf",
                                       "urgency_signals": "URGENT"})
        self.assertEqual(result["attachment_names"], ["invoice.pdf"])
        self.assertEqual(result["urgency_signals"], ["URGENT"])

    def test_link_as_plain_string_and_aliases(self):
        result = normalize_extraction({"links": [
            "https://example.com/x",
            {"text": "Click", "href": "https://example.com/y"},
            {"url": "https://example.com/z"},
            "",
        ]})
        self.assertEqual(result["links"], [
            {"display_text": "", "url": "https://example.com/x"},
            {"display_text": "Click", "url": "https://example.com/y"},
            {"display_text": "", "url": "https://example.com/z"},
        ])

    def test_none_and_number_coercion(self):
        result = normalize_extraction({"sender_display": None, "visible_text": 123,
                                       "attachment_names": [None, "a.pdf", ""]})
        self.assertEqual(result["sender_display"], "")
        self.assertEqual(result["visible_text"], "123")
        self.assertEqual(result["attachment_names"], ["a.pdf"])

    def test_vietnamese_preserved(self):
        result = parse_model_output('{"visible_text": "Khẩn cấp: tài khoản sẽ bị khóa"}')
        self.assertEqual(result["visible_text"], "Khẩn cấp: tài khoản sẽ bị khóa")

    def test_no_json_raises(self):
        for bad in ["", "   ", "no json here", "[1, 2, 3]"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_model_output(bad)


if __name__ == "__main__":
    unittest.main()
