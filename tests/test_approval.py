import unittest

from nord_thor.approval import (
    authorize,
    create_challenge,
    decision_response,
    validate_decision,
)


class ApprovalTests(unittest.TestCase):

    def setUp(self):
        self.review = {
            "package": "nord-diagnostics",
            "version": "0.1.0",
            "artifactSha256": "a" * 64,
        }

    def test_valid_approval(self):
        self.assertTrue(authorize(
            self.review,
            "install",
            lambda challenge: decision_response(challenge, True),
        ))

    def test_explicit_denial(self):
        self.assertFalse(authorize(
            self.review,
            "install",
            lambda challenge: decision_response(challenge, False),
        ))

    def test_boolean_alone_is_insufficient(self):
        self.assertFalse(authorize(
            self.review, "install", lambda challenge: True
        ))

    def test_wrong_digest_rejected(self):
        def provider(challenge):
            response = decision_response(challenge, True)
            response["digest"] = "b" * 64
            return response

        self.assertFalse(authorize(
            self.review, "install", provider
        ))

    def test_modified_review_rejected(self):
        def provider(challenge):
            challenge["review"]["version"] = "9.9.9"
            return decision_response(challenge, True)

        self.assertFalse(authorize(
            self.review, "install", provider
        ))

    def test_replayed_decision_rejected(self):
        original = create_challenge(self.review, "install")
        response = decision_response(original, True)

        self.assertFalse(authorize(
            self.review, "install", lambda challenge: response
        ))

    def test_install_approval_cannot_authorize_publication(self):
        original = create_challenge(self.review, "install")
        publication = create_challenge(self.review, "publish")

        self.assertFalse(validate_decision(
            publication, decision_response(original, True)
        ))

    def test_provider_failure_denies_authorization(self):
        def provider(challenge):
            raise OSError("Authorization provider unavailable.")

        self.assertFalse(authorize(
            self.review, "install", provider
        ))

    def test_unknown_response_fields_rejected(self):
        def provider(challenge):
            response = decision_response(challenge, True)
            response["uid"] = 0
            return response

        self.assertFalse(authorize(
            self.review, "install", provider
        ))

    def test_review_snapshot_is_independent(self):
        challenge = create_challenge(self.review, "install")
        self.review["version"] = "2.0.0"

        self.assertEqual(
            challenge["review"]["version"], "0.1.0"
        )


if __name__ == "__main__":
    unittest.main()
