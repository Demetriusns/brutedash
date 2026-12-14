"""SMTP STARTTLS must verify the mail server's certificate (2026-12-14).

Before this fix both send paths called starttls() with no context, which
encrypts but never checks the certificate -- any man-in-the-middle cert
would be accepted along with the SMTP login. These tests fake the SMTP
class and pin that a verifying default context (CERT_REQUIRED +
hostname check) is what reaches starttls() at both call sites:
notify._send (alert/escalation/report mail) and weekly.email_report's
direct-SMTP fallback.
"""
import os
import ssl
import unittest
from unittest import mock

from netmon import notify as notifm
from netmon import weekly as weeklym


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port
        self.starttls_kwargs = None
        self.logged_in = None
        self.sent = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, **kwargs):
        self.starttls_kwargs = kwargs

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, msg):
        self.sent.append(msg)


def assert_verifying_context(testcase, fake):
    testcase.assertIsNotNone(fake.starttls_kwargs,
                             "starttls() was never called")
    ctx = fake.starttls_kwargs.get("context")
    testcase.assertIsNotNone(ctx,
                             "starttls() called without an ssl context")
    testcase.assertTrue(ctx.check_hostname)
    testcase.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)


class NotifySendTlsTests(unittest.TestCase):
    def setUp(self):
        FakeSMTP.instances = []

    def test_notify_send_verifies_cert(self):
        config = {"host": "mail.example.com", "port": 587,
                  "user": "owner@example.com", "password": "pw",
                  "to": "owner@example.com", "from": "owner@example.com"}
        with mock.patch.object(notifm.smtplib, "SMTP", FakeSMTP):
            notifm._send(config, "Subject", "Body")
        self.assertEqual(len(FakeSMTP.instances), 1)
        fake = FakeSMTP.instances[0]
        assert_verifying_context(self, fake)
        self.assertEqual(fake.logged_in, ("owner@example.com", "pw"))
        self.assertEqual(len(fake.sent), 1)


class WeeklySendTlsTests(unittest.TestCase):
    def setUp(self):
        FakeSMTP.instances = []

    def test_weekly_fallback_verifies_cert(self):
        env = {"NETMON_SMTP_HOST": "mail.example.com",
               "NETMON_SMTP_PORT": "587",
               "NETMON_SMTP_USER": "owner@example.com",
               "NETMON_SMTP_PASS": "pw",
               "NETMON_ALERT_TO": "owner@example.com"}
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(weeklym.smtplib, "SMTP", FakeSMTP):
            self.assertTrue(weeklym.email_report("report text"))
        self.assertEqual(len(FakeSMTP.instances), 1)
        fake = FakeSMTP.instances[0]
        assert_verifying_context(self, fake)
        self.assertEqual(len(fake.sent), 1)


if __name__ == "__main__":
    unittest.main()
