"""Authorization v3 carries the complete native graph, never a password."""
from copy import deepcopy
import hashlib
import socket
import unittest
from unittest.mock import patch

from nord_thor import protected_authorization as broker
from nord_thor.approval import ApprovalError, authorize, create_challenge
from nord_thor.dependency_review import MAX_PACKET, dependency_review
from nord_thor.staging import canonical_json


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def fixture(count=2, width=6):
    def package(i, app=False):
        name = ("editor" if app else f"lib{i}").ljust(width, "x")
        return dict(package=name, version="1+git".ljust(width, "0"), architecture="x86_64",
                    artifactSha256=sha(name), publisher="studio", applications=["nord.editor"] if app else [],
                    action="reuse" if i % 2 and not app else "install",
                    type="application" if app else "library", dependencies=[])

    libs = [package(i) for i in range(count)]
    root = package(count, True)
    root["dependencies"] = [{key: p[key] for key in ("package", "version", "architecture", "artifactSha256")}
                            for p in libs]
    packages = [*libs, root]
    plan = dict(packages=packages, architecture="x86_64", installCount=count + 1 - count // 2,
                reuseCount=count // 2, root={key: root[key] for key in ("package", "version", "architecture")})
    install = dict(plan=plan, receiptSha256=sha("receipt"), publisherPolicyVerified=True,
                   transactionRevalidated=True)
    pins = deepcopy(packages)
    for p in pins:
        del p["action"]
        p["publisherKeySha256"] = sha("key")
    lock = dict(formatVersion=1, environment="nordos", application="nord.editor", architecture="x86_64",
                root=pins[-1], libraries=pins[:-1])
    env = dict(root=pins[-1], libraries=pins[:-1], receiptSha256=sha("receipt"),
               lockSha256=hashlib.sha256(canonical_json(lock) + b"\n").hexdigest())
    publish = dict(dependencyEnvironment=env, publisher="studio", application="nord.editor",
                   version=root["version"], artifactSha256=root["artifactSha256"], publicationSha256=sha("pub"))
    return install, publish


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.install, self.publish = fixture()

    def packet(self, review, operation="install"):
        return broker.request_packet(create_challenge(review, operation), "reviewer")

    def test_order_and_identity(self):
        fields = self.packet(self.install).decode().split("\n")
        self.assertEqual(fields[0], "NORD-AUTH-REQUEST-3")
        self.assertEqual(fields[3:9], ["reviewer", "Install", "nord.editor", "studio", "1+git0", "editor"])
        self.assertEqual(fields[12], "2")
        self.assertEqual(fields[13::4], ["install", "reuse"])
        self.assertEqual(fields[16::4], [sha("lib0xx"), sha("lib1xx")])
        final = self.packet(self.publish, "publish").decode().split("\n")
        self.assertEqual(final[11], self.publish["publicationSha256"])
        self.assertEqual(final[13::4], ["private", "private"])
        self.assertEqual(final[16::4], fields[16::4])

    def test_full_size_and_excess(self):
        for review, op in zip(fixture(63, 128), ("install", "publish")):
            self.assertLessEqual(len(self.packet(review, op)), MAX_PACKET)
        for review, op in zip(fixture(64), ("install", "publish")):
            with self.assertRaises(ApprovalError):
                self.packet(review, op)

    def test_policy_and_graph_mismatch(self):
        for key in ("publisherPolicyVerified", "transactionRevalidated"):
            with self.assertRaises(ApprovalError):
                self.packet(dict(self.install, **{key: False}))
        for field, value in (("publisher", "elsewhere"), ("action", "private"), ("architecture", "all"),
                             ("type", "application"), ("package", "lib\nInstall"), ("version", "2"),
                             ("applications", ["other"]), ("artifactSha256", "z" * 64)):
            review = deepcopy(self.install)
            review["plan"]["packages"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ApprovalError):
                self.packet(review)
        for change in ("missing", "unrelated", "duplicate", "wrong root", "downgrade"):
            review = deepcopy(self.install)
            items = review["plan"]["packages"]
            if change == "missing":
                del items[0]
            if change == "unrelated":
                items[-1]["dependencies"].pop()
            if change == "duplicate":
                items.insert(0, deepcopy(items[0]))
            if change == "wrong root":
                review["plan"]["root"]["package"] = "oops"
            if change == "downgrade":
                del items[:-1]
            with self.subTest(change=change), self.assertRaises(ApprovalError):
                self.packet(review)

    def test_changed_envelope_or_pin(self):
        challenge = create_challenge(self.install, "install")
        challenge["review"]["receiptSha256"] = sha("changed")
        with self.assertRaises(ApprovalError):
            broker.request_packet(challenge, "reviewer")
        self.publish["dependencyEnvironment"]["libraries"][0]["version"] = "bad"
        with self.assertRaises(ApprovalError):
            self.packet(self.publish, "publish")

    def test_closure_matches_both_reviews(self):
        binding = dependency_review(create_challenge(self.install, "install")).binding
        self.assertEqual(binding, dependency_review(create_challenge(self.publish, "publish")).binding)

    def provider(self):
        # Real kernel socketpairs and SCM_RIGHTS. Only identity and PAM use test doubles.
        channel, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        for endpoint in (channel, other):
            self.addCleanup(endpoint.close)
        self.enterContext(patch.object(broker, "session_administrator", return_value="reviewer"))
        self.enterContext(patch.object(broker, "validate_channel"))
        self.pam = self.enterContext(patch.object(broker, "authenticate", return_value=True))
        self.packets = []
        self.mode = "submit"
        original = socket.send_fds

        def deliver(sock, data, fds):
            sent = original(sock, data, fds)
            packet, received, flags, _ = socket.recv_fds(other, MAX_PACKET, 1)
            self.assertEqual(len(received), 1)
            with socket.socket(fileno=received[0]) as stream:
                self.assertEqual(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC), 0)
                self.assertEqual(stream.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE), socket.SOCK_STREAM)
                fields = packet.decode().split("\n")
                self.packets.append(fields)
                reply = ["NORD-AUTH-RESULT-3", fields[1], fields[2], fields[4], "submitted"]
                if self.mode == "downgrade":
                    reply[0] = "NORD-AUTH-RESULT-2"
                if self.mode == "preview":
                    reply[0] = "NORD-AUTH-PREVIEW-RESULT-3"
                if self.mode == "cancel":
                    reply[-1] = "cancelled"
                if self.mode == "replay":
                    reply[1:3] = self.packets[0][1:3]
                other.send("\n".join(reply).encode())
            return sent
        self.enterContext(patch.object(socket, "send_fds", side_effect=deliver))
        return broker.protected_provider(channel, 1000)

    def test_two_steps_are_one_use(self):
        provider = self.provider()
        self.assertFalse(authorize(self.publish, "publish", provider))
        self.assertTrue(authorize(self.install, "install", provider))
        self.assertTrue(authorize(self.publish, "publish", provider))
        self.assertFalse(authorize(self.publish, "publish", provider))
        self.assertEqual(self.pam.call_count, 2)
        self.assertEqual([p[4] for p in self.packets], ["Install", "Publish"])

    def test_wrong_response_never_authenticates(self):
        provider = self.provider()
        for self.mode in ("downgrade", "preview", "cancel"):
            self.assertFalse(authorize(self.install, "install", provider))
        self.pam.assert_not_called()
        self.mode = "submit"
        self.assertTrue(authorize(self.install, "install", provider))
        self.mode = "replay"
        self.assertFalse(authorize(self.publish, "publish", provider))
        self.assertEqual(self.pam.call_count, 1)

    def test_failed_authentication_invalidates_the_pair(self):
        provider = self.provider()
        self.pam.return_value = False
        self.assertFalse(authorize(self.install, "install", provider))
        self.pam.return_value = True
        self.assertFalse(authorize(self.publish, "publish", provider))
        self.assertTrue(authorize(self.install, "install", provider))
        self.pam.return_value = False
        self.assertFalse(authorize(self.publish, "publish", provider))
        self.pam.return_value = True
        self.assertFalse(authorize(self.publish, "publish", provider))
        self.assertEqual(self.pam.call_count, 3)

    def test_invalid_counts_and_account(self):
        for count in (True, 1.0, -1, 2):
            self.install["plan"]["reuseCount"] = count
            with self.assertRaises(ApprovalError):
                self.packet(self.install)
        self.install["plan"]["reuseCount"] = 1
        challenge = create_challenge(self.install, "install")
        for user in ("", "0admin", ".admin", "a" * 65, "admin\nInstall"):
            with self.assertRaises(ApprovalError):
                broker.request_packet(challenge, user)

    def test_mismatched_or_downgraded_publication(self):
        provider = self.provider()
        for variant in ("downgrade", "receipt", "changed graph"):
            self.assertTrue(authorize(self.install, "install", provider))
            other = deepcopy(self.publish)
            if variant == "downgrade":
                del other["dependencyEnvironment"]
            elif variant == "receipt":
                other["dependencyEnvironment"]["receiptSha256"] = sha("other")
            else:
                other = fixture(3)[1]
            self.assertFalse(authorize(other, "publish", provider))
            self.assertFalse(authorize(self.publish, "publish", provider))
        self.assertEqual(self.pam.call_count, 3)
