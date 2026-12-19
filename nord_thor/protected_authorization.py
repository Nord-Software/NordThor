"""Thor approval provider for a root-launched, isolated NordOS session."""

import grp
import os
import pwd
import re
import select
import socket
import struct
import subprocess

from .approval import ApprovalError, decision_response
from .dependency_review import dependency_review, encode
from .graphical_consent import transaction_metadata
from .package import SHA256, valid_identifier, valid_version


AUTHENTICATOR = "/usr/bin/nord-admin-authenticate-fd"
ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")


def session_administrator(uid):
    if os.geteuid() != 0 or type(uid) is not int or uid <= 0:
        raise ApprovalError("Invalid session authority.")

    try:
        account = pwd.getpwuid(uid)
        admin_group = grp.getgrnam("nord-admin").gr_gid
    except (KeyError, OverflowError) as error:
        raise ApprovalError("Administrator unavailable.") from error

    name = account.pw_name
    if (
        not ACCOUNT.fullmatch(name)
        or admin_group not in os.getgrouplist(name, account.pw_gid)
    ):
        raise ApprovalError("This session cannot authorize installations.")

    return name


def validate_channel(channel):
    # SO_PEERCRED identifies the creator of this inherited socketpair.
    # Session identity comes from the trusted launcher, never from the queue.
    if (
        channel.fileno() < 3
        or channel.family != socket.AF_UNIX
        or channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
        or channel.getsockname()
        or channel.getpeername()
    ):
        raise ApprovalError("Invalid compositor channel.")

    credentials = channel.getsockopt(
        socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
    )
    _, uid, _ = struct.unpack("3i", credentials)
    if uid != 0:
        raise ApprovalError("Untrusted compositor channel.")


def request_packet(challenge, account):
    return _packet(challenge, account, dependency_review(challenge))


def _packet(challenge, account, review):
    if not ACCOUNT.fullmatch(account):
        raise ApprovalError("Invalid administrator.")
    if review is not None:
        return encode(challenge, account, review)
    application, publisher, version, _ = transaction_metadata(challenge)
    if (
        not valid_identifier(application)
        or not valid_identifier(publisher)
        or not valid_version(version)
        or not ACCOUNT.fullmatch(account)
        or not SHA256.fullmatch(challenge["nonce"])
        or not SHA256.fullmatch(challenge["digest"])
    ):
        raise ApprovalError("Invalid protected request.")

    return "\n".join((
        "NORD-AUTH-REQUEST-2", challenge["nonce"], challenge["digest"],
        account, challenge["operation"].capitalize(), application, publisher, version,
    )).encode("ascii")


def authenticate(account, stream):
    # Only the compositor writes this stream. The helper consumes its bounded
    # frame and requires EOF. Python never reads or buffers the password.
    descriptor = stream.fileno()
    result = subprocess.run(
        [AUTHENTICATOR, account, str(descriptor)],
        pass_fds=(descriptor,),
        stdin=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
        timeout=125,
        check=False,
    )
    return result.returncode == 0


def protected_provider(channel, uid):
    account = session_administrator(uid)
    validate_channel(channel)
    channel.set_inheritable(False)
    channel.settimeout(95)

    pending = None

    def provider(challenge):
        nonlocal pending
        # A Publish attempt consumes the preceding Install even if it fails.
        previous, pending = pending, None
        denied = decision_response(challenge, False)
        if session_administrator(uid) != account:
            return denied

        review = dependency_review(challenge)
        if challenge["operation"] == "publish" and (review is not None or previous is not None):
            if review is None or previous != review.binding:
                return denied
        packet = _packet(challenge, account, review)
        protocol = "NORD-AUTH-RESULT-3" if review is not None else "NORD-AUTH-RESULT-2"
        expected = "\n".join((
            protocol, challenge["nonce"], challenge["digest"],
            challenge["operation"].capitalize(), "submitted",
        )).encode("ascii")

        # New one-use credential stream for each Install or Publish review.
        reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with reader:
            with writer:
                sent = socket.send_fds(channel, [packet], [writer.fileno()])
                if sent != len(packet):
                    return denied

            response, _, flags, _ = channel.recvmsg(len(expected) + 1)
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or response != expected:
                return denied

            if not authenticate(account, reader):
                return denied

        # No other packet is valid until the next challenge. A readable
        # channel here also covers a session that ended during PAM.
        if select.select([channel], [], [], 0)[0]:
            return denied
        if session_administrator(uid) != account:
            return denied
        if review is not None and challenge["operation"] == "install":
            pending = review.binding
        return decision_response(challenge, True)

    return provider
