import unittest
from unittest.mock import Mock

from nord_thor.approval import authorize, decision_response
from nord_thor.graphical_consent import (
    consent_provider,
    presentation,
)


class GraphicalConsentTests(unittest.TestCase):

    def setUp(self):
        self.review = {
            "plan": {
                "packages": [{
                    "package": "nord-diagnostics",
                    "applications": ["nord-diagnostics"],
                    "publisher": "nord-diagnostics-dev",
                    "version": "0.1.0",
                    "artifactSha256": "a" * 64,
                }]
            }
        }

    def test_graphical_denial_stops_authorization(self):
        administrator = Mock()

        provider = consent_provider(
            administrator,
            presenter=lambda challenge: False,
        )

        self.assertFalse(
            authorize(self.review, "install", provider)
        )

        administrator.assert_not_called()

    def test_graphical_consent_is_not_admin_approval(self):
        provider = consent_provider(
            lambda challenge: decision_response(challenge, False),
            presenter=lambda challenge: True,
        )

        self.assertFalse(
            authorize(self.review, "install", provider)
        )

    def test_both_decisions_required(self):
        provider = consent_provider(
            lambda challenge: decision_response(challenge, True),
            presenter=lambda challenge: True,
        )

        self.assertTrue(
            authorize(self.review, "install", provider)
        )

    def test_unavailable_dialog_denies_transaction(self):
        def unavailable(challenge):
            raise OSError("Dialog unavailable.")

        administrator = Mock()

        provider = consent_provider(
            administrator,
            presenter=unavailable,
        )

        self.assertFalse(
            authorize(self.review, "install", provider)
        )

        administrator.assert_not_called()

    def test_verified_installation_metadata(self):
        result = presentation({
            "operation": "install",
            "review": self.review,
        })

        self.assertEqual(result[0], "nord-diagnostics")
        self.assertEqual(result[1], "applications.install")
        self.assertIn("nord-diagnostics-dev", result[2])
        self.assertIn("0.1.0", result[2])
        self.assertIn("a" * 64, result[3])

    def test_verified_publication_metadata(self):
        result = presentation({
            "operation": "publish",
            "review": {
                "application": "nord-diagnostics",
                "publisher": "nord-diagnostics-dev",
                "version": "0.1.0",
                "artifactSha256": "a" * 64,
                "publicationSha256": "b" * 64,
            },
        })

        self.assertEqual(result[1], "applications.publish")
        self.assertIn("b" * 64, result[3])


if __name__ == "__main__":
    unittest.main()
