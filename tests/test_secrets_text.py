"""Cross-language hardcoded-secret detection (hardcoded_secrets.find_secrets_text)."""
import unittest

from harvest.detectors.hardcoded_secrets import find_secrets_text


def rules_of(data):
    return [hit[3] for hit in find_secrets_text(data)]


class SecretsText(unittest.TestCase):
    def test_high_entropy_value_is_flagged_in_js(self):
        self.assertIn("secret.hardcoded-value", rules_of(b'const apiKey = "sk_live_9fQ2zR8mPx4nL1qTw7Ks";'))

    def test_high_entropy_value_is_flagged_in_yaml(self):
        self.assertIn("secret.hardcoded-value", rules_of(b'db_password: "Tr0ub4dor&zX9qLmP2"'))

    def test_placeholder_values_are_not_flagged(self):
        for value in (b'"changeme"', b'"your-api-key-here"', b'"xxxxxxxxxxxx"', b'"<insert-token>"'):
            self.assertEqual(rules_of(b"api_token = " + value), [])

    def test_short_or_low_variety_values_are_not_flagged(self):
        self.assertEqual(rules_of(b'password = "short1"'), [])
        self.assertEqual(rules_of(b'secret_key = "aaaaaaaaaaaaaaaaaaaa"'), [])

    def test_unrelated_assignment_is_not_flagged(self):
        self.assertEqual(rules_of(b'username = "jsmith_9fQ2zR8mPx4nL1qTw7"'), [])


if __name__ == "__main__":
    unittest.main()
