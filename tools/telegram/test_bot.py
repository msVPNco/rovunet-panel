import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch
import bot

CFG = dict(bot='123:fake', host='example.invalid', users={'42': 'a'*32}, admins=['7'])
STATUS = dict(version=1, account_status='active', limit_bytes=3<<30, used_bytes=1<<30,
              metering_status='partial', expires_at=None, generated_at='2026-01-01T00:00:00Z')


def message(uid, text):
    return {'from': {'id': uid}, 'chat': {'id': uid, 'type': 'private'}, 'text': text}


class TestBot(unittest.TestCase):
    @patch('bot.request', return_value=STATUS)
    def test_permissions(self, fetch):
        m = message(42, '/status')
        m['chat']['type'] = 'group'
        self.assertIsNone(bot.reply(CFG, m))
        m['chat'] = dict(type='private', id=7)
        self.assertIsNone(bot.reply(CFG, m))
        for cmd in ['/admin', '/status 42', '/status', 'https://secret.invalid']:
            self.assertNotIn('secret', bot.reply(CFG, message(9, cmd)))
        fetch.assert_not_called()
        for uid, cmd in [(7, '/status 42'), (42, '/status')]:
            answer = bot.reply(CFG, message(uid, cmd))
            self.assertIn('ناقص', answer)
            self.assertNotIn('2.00 GiB', answer)
            self.assertNotIn('a'*32, answer)
            fetch.assert_called_with(CFG['host'], '/sub/' + 'a'*32 + '.status.json')
        self.assertIn('1', bot.reply(CFG, message(7, '/admin')))

    def test_meter(self):
        self.assertIn('2.00 GiB', bot.report(dict(STATUS, metering_status='complete')))
        self.assertIn('نامشخص', bot.report(dict(STATUS, used_bytes=None)))
        with self.assertRaises(ValueError):
            bot.report(dict(STATUS, used_bytes=-1))

    @patch('bot.request')
    def test_v2_status_for_customer_and_admin(self, fetch):
        token = 'b' * 32
        cfg = dict(CFG, users={'42': '/v2/sub/' + token + '.windows.json'})
        fetch.return_value = dict(version=2, account_status='hold', limit_kind='finite',
                                  expiry_kind='none', limit_bytes=3 << 30,
                                  confirmed_bytes=1 << 30, pending_bytes=1 << 29,
                                  coverage='partial', measurement='accounted_lower_bound', expires_at=None,
                                  generated_at='2026-01-01T00:00:00Z')
        for uid, command in [(42, '/status'), (7, '/status 42')]:
            answer = bot.reply(cfg, message(uid, command))
            self.assertIn('معلق', answer)
            self.assertIn('مصرف تأییدشده: 1.00 GiB', answer)
            self.assertIn('در انتظار ثبت نهایی: 0.50 GiB', answer)
            self.assertIn('بدون تاریخ انقضا', answer)
            self.assertIn('مانده قطعی نیست', answer)
            self.assertNotIn('مانده در گزارش', answer)
            fetch.assert_called_with(CFG['host'], '/v2/sub/' + token + '.status.json')
        fetch.return_value = STATUS
        self.assertEqual(bot.UNAVAILABLE, bot.reply(cfg, message(42, '/status')))

    def test_v2_unmetered_and_unavailable_are_distinct(self):
        unmetered = dict(version=2, account_status='active', limit_kind='unlimited',
                         limit_bytes=None, expiry_kind='none', expires_at=None,
                         confirmed_bytes=None, pending_bytes=None, coverage='not_metered',
                         measurement='none', generated_at=STATUS['generated_at'])
        answer = bot.report(unmetered, 2)
        self.assertIn('بدون سقف', answer)
        self.assertIn('بدون تاریخ انقضا', answer)
        self.assertIn('اندازه‌گیری نمی‌شود', answer)
        unavailable = dict(unmetered, account_status='hold', expiry_kind='unknown',
                           coverage='unavailable', measurement='unknown', limit_kind='unknown')
        answer = bot.report(unavailable, 2)
        self.assertIn('مصرف نامشخص است', answer)
        self.assertIn('انقضا: نامشخص', answer)
        self.assertNotIn('اندازه‌گیری نمی‌شود', answer)
        with self.assertRaises((ValueError, KeyError)):
            bot.report(dict(unmetered, expiry_kind='none', expires_at=STATUS['generated_at']), 2)
        with self.assertRaises((ValueError, KeyError)):
            bot.report(dict(unmetered, coverage='unavailable'), 2)

    def test_subscription_binding_rejects_external_urls_and_queries(self):
        for path in ('https://external.invalid/sub/' + 'a' * 32 + '.json',
                     '/v2/sub/' + 'a' * 32 + '.json?foo=bar',
                     '/v2/sub/' + 'a' * 32 + '.status.json'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                bot.subscription(path)

    @patch('bot.request', side_effect=ValueError('secret'))
    def test_error(self, fetch):
        self.assertEqual(bot.UNAVAILABLE, bot.reply(CFG, message(42, '/status')))

    def test_retry_keeps_only_the_unsent_update_unacknowledged(self):
        first = dict(update_id=10, message=message(7, '/id'))
        second = dict(update_id=11, message=message(42, '/id'))
        calls = [[first, second], {}, bot.HTTPStatusError(429), [second], {}, KeyboardInterrupt()]
        with patch('bot.api', side_effect=calls) as telegram, patch('bot.time.sleep'), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            bot.run(CFG)
        polls = [c.kwargs['offset'] for c in telegram.call_args_list if c.args[1] == 'getUpdates']
        self.assertEqual([0, 11, 12], polls)
        recipients = [c.kwargs['chat_id'] for c in telegram.call_args_list if c.args[1] == 'sendMessage']
        self.assertEqual([7, 42, 42], recipients)

    def test_permanently_rejected_reply_does_not_stall_the_queue(self):
        first = dict(update_id=10, message=message(7, '/id'))
        second = dict(update_id=11, message=message(42, '/id'))
        calls = [[first, second], bot.HTTPStatusError(403), {}, KeyboardInterrupt()]
        with patch('bot.api', side_effect=calls) as telegram, contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(KeyboardInterrupt):
            bot.run(CFG)
        self.assertEqual(42, telegram.call_args_list[2].kwargs['chat_id'])
        self.assertEqual(12, telegram.call_args_list[3].kwargs['offset'])

    def test_config(self):
        with tempfile.NamedTemporaryFile('w') as f:
            json.dump(CFG, f)
            f.flush()
            self.assertEqual(bot.config(f.name), CFG)
            os.chmod(f.name, 0o644)
            with self.assertRaises(ValueError):
                bot.config(f.name)
