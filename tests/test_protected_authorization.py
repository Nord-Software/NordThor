"""The preview, session identity, user consent and PAM are separate checks."""

import socket
import struct
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from nord_thor import protected_authorization as protected
from nord_thor.approval import ApprovalError, authorize, create_challenge
from nord_thor.system_install import main


class ProtectedAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.package = {
            "applications": ["nord-write"],
            "publisher": "nord-software",
            "version": "0.4.1+git",
            "artifactSha256": "a" * 64,
        }
        self.review = {"plan": {"packages": [self.package]}}
        self.channel = MagicMock()
        self.channel.family = socket.AF_UNIX
        self.channel.fileno.return_value = 7
        self.channel.getsockname.return_value = ""
        self.channel.getpeername.return_value = ""
        self.channel.getsockopt.side_effect = self.options
        self.owner = 0
        self.kind = socket.SOCK_SEQPACKET
        self.packets = []
        self.reply = lambda data: data
        self.flags = 0
        self.channel.recvmsg.side_effect = self.receive
        self.streams = []
        self.mock(protected.os, "geteuid", return_value=0)
        self.account = SimpleNamespace(pw_name="alice", pw_gid=2000)
        self.mock(protected.pwd, "getpwuid", return_value=self.account)
        self.mock(protected.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=42))
        self.groups = self.mock(protected.os, "getgrouplist", return_value=[2000, 42])
        self.mock(socket, "socketpair", side_effect=self.stream_pair)
        self.mock(socket, "send_fds", side_effect=self.send)
        self.poll = self.mock(protected.select, "select", return_value=([], [], []))
        self.run = self.mock(
            protected.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
        )

    def mock(self, module, name, **kwargs):
        item = patch.object(module, name, **kwargs)
        self.addCleanup(item.stop)
        return item.start()

    def options(self, level, option, *args):
        if option == socket.SO_TYPE:
            return self.kind
        self.assertEqual(option, socket.SO_PEERCRED)
        return struct.pack("3i", 10, self.owner, 0)

    def stream_pair(self, *args):
        pair = MagicMock(), MagicMock()
        self.streams.append(pair)
        pair[0].fileno.return_value = 10 * len(self.streams)
        pair[1].fileno.return_value = 10 * len(self.streams) + 1
        return pair

    def send(self, channel, packets, descriptors):
        self.assertEqual(descriptors, [self.streams[-1][1].fileno()])
        self.packets.append(packets[0].decode("ascii").split("\n"))
        return len(packets[0])

    def receive(self, _):
        _, nonce, digest, _, action, *_ = self.packets[-1]
        fields = ["NORD-AUTH-RESULT-2", nonce, digest, action, "submitted"]
        return "\n".join(self.reply(fields)).encode("ascii"), [], self.flags, None

    def provider(self):
        return protected.protected_provider(self.channel, 1000)

    def test_uses_fresh_streams_and_bound_account_for_both_phases(self):
        provider = self.provider()
        self.assertTrue(authorize(self.review, "install", provider))
        publication = {
            **self.package, "application": "nord-write", "publicationSha256": "b" * 64
        }
        self.assertTrue(authorize(publication, "publish", provider))
        self.assertNotEqual(self.packets[0][1:3], self.packets[1][1:3])
        self.assertEqual(self.run.call_count, 2)
        for index, action in enumerate(("Install", "Publish")):
            packet = self.packets[index]
            self.assertEqual(packet[0], "NORD-AUTH-REQUEST-2")
            self.assertEqual(packet[3:], [
                "alice", action, "nord-write", "nord-software", "0.4.1+git"
            ])
            call = self.run.call_args_list[index]
            descriptor = self.streams[index][0].fileno()
            self.assertEqual(call.args[0], [protected.AUTHENTICATOR, "alice", str(descriptor)])
            self.assertEqual(call.kwargs["pass_fds"], (descriptor,))
            self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)
            for endpoint in self.streams[index]:
                endpoint.__exit__.assert_called_once()
                endpoint.recv.assert_not_called()

    def test_mismatched_cancelled_or_extra_fields_never_start_pam(self):
        for index, invalid in enumerate((
            "NORD-AUTH-RESULT-1", "bad nonce", "bad digest", "Publish", "cancelled"
        )):
            with self.subTest(index=index):
                self.reply = lambda fields: fields[:index] + [invalid] + fields[index+1:]
                self.assertFalse(authorize(self.review, "install", self.provider()))
        self.reply = lambda fields: fields + ["unexpected"]
        self.assertFalse(authorize(self.review, "install", self.provider()))
        self.run.assert_not_called()

    def test_truncation_timeout_and_disconnect_deny(self):
        for flag in (socket.MSG_TRUNC, socket.MSG_CTRUNC):
            self.flags = flag
            self.assertFalse(authorize(self.review, "install", self.provider()))
        self.channel.recvmsg.side_effect = [TimeoutError(), ConnectionResetError()]
        for _ in range(2):
            self.assertFalse(authorize(self.review, "install", self.provider()))
        self.run.assert_not_called()

    def test_pam_failure_or_timeout_cannot_be_replaced_by_consent(self):
        self.run.side_effect = [
            subprocess.CompletedProcess([], 1), subprocess.TimeoutExpired([], 125)
        ]
        for _ in range(2):
            self.assertFalse(authorize(self.review, "install", self.provider()))
        self.assertEqual(self.run.call_count, 2)

    def test_session_lost_during_pam_cannot_authorize(self):
        self.poll.return_value = ([self.channel], [], [])
        self.assertFalse(authorize(self.review, "install", self.provider()))
        self.run.assert_called_once()
        self.poll.assert_called_once_with([self.channel], [], [], 0)

    def test_authority_and_identity_are_rechecked(self):
        self.groups.return_value = [2000]
        with self.assertRaises(ApprovalError):
            self.provider()
        self.groups.return_value = [42]
        provider = self.provider()
        self.account.pw_name = "bob"
        self.assertFalse(authorize(self.review, "install", provider))
        self.run.assert_not_called()
        self.account.pw_name = "alice"
        self.groups.side_effect = [[42], []]
        self.assertFalse(authorize(self.review, "install", provider))
        self.run.assert_called_once()

    def test_rejects_wrong_descriptor_owner_type_and_named_sockets(self):
        self.owner = 1000
        with self.assertRaises(ApprovalError):
            self.provider()
        self.owner = 0
        self.kind = socket.SOCK_STREAM
        with self.assertRaises(ApprovalError):
            self.provider()
        self.kind = socket.SOCK_SEQPACKET
        self.channel.getpeername.return_value = "/tmp/test"
        with self.assertRaises(ApprovalError):
            self.provider()

    def test_untrusted_text_cannot_add_protocol_fields(self):
        for field in ("publisher", "version"):
            original = self.package[field]
            self.package[field] += "\nInstall"
            with self.assertRaises(ApprovalError):
                protected.request_packet(create_challenge(self.review, "install"), "alice")
            self.package[field] = original

    def test_protected_mode_never_falls_back_to_console(self):
        with patch("nord_thor.system_install.install_system_application") as install, \
                patch("nord_thor.system_install.os.umask"), patch("sys.stderr"):
            self.assertEqual(1, main([
                "editor.npkg", "--publisher", "nord", "--protected-session", "1000", "0"
            ]))
            install.assert_not_called()
