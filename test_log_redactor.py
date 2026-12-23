import unittest
from log_redactor import redact

class TestRedact(unittest.TestCase):
    def test_email_ip_phone(self):
        clean, counts = redact("user ada@example.com from 192.168.1.10 called +62 812-3456-7890")
        self.assertNotIn("ada@example.com", clean)
        self.assertNotIn("192.168.1.10", clean)
        self.assertIn("[EMAIL]", clean); self.assertIn("[IP]", clean)
        self.assertEqual(counts["EMAIL"], 1); self.assertEqual(counts["IP"], 1)
    def test_secrets(self):
        clean, counts = redact("api_key=abc123XYZ token: hunter2value sk-1234567890abcdefghij")
        self.assertNotIn("abc123XYZ", clean)
        self.assertNotIn("hunter2value", clean)
        self.assertNotIn("sk-1234567890abcdefghij", clean)
        self.assertGreaterEqual(counts["SECRET"], 3)
    def test_clean_text_unchanged(self):
        clean, counts = redact("INFO server started on port 8080")
        self.assertEqual(clean, "INFO server started on port 8080")
        self.assertEqual(sum(counts.values()), 0)

if __name__ == "__main__":
    unittest.main()
