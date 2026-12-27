import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest.mock import Mock, patch
import bot

CFG = dict(bot='123:fake', host='example.invalid', users={'42': 'a'*32}, admins=['7'])
STATUS = dict(version=1, account_status='active', limit_bytes=3<<30, used_bytes=1<<30,
              metering_status='partial', expires_at=None, generated_at='2026-01-01T00:00:00Z')


def message(uid, text):
    return {'from': {'id': uid}, 'chat': {'id': uid, 'type': 'private'}, 'text': text}


class TestBot(unittest.TestCase):
    def test_backoff_honors_telegram_retry_after_without_acknowledging(self):
        update = dict(update_id=312, message=message(42, '/id'))
        with patch('bot.http.client.HTTPSConnection') as conn, patch('bot.time.sleep') as wait, \
                contextlib.redirect_stderr(io.StringIO()) as log, self.assertRaises(KeyboardInterrupt):
            batch = json.dumps({'ok': True, 'result': [update]}).encode()
            limited = b'{"ok":false,"description":"private","parameters":{"retry_after":29}}'
            conn.return_value.getresponse.side_effect = [
                Mock(status=200, read=Mock(return_value=batch)),
                Mock(status=429, read=Mock(return_value=limited)),
                Mock(status=200, read=Mock(return_value=batch)),
                Mock(status=200, read=Mock(return_value=b'{"ok":true,"result":{}}')),
                KeyboardInterrupt(),
            ]
            bot.run(CFG)
        wait.assert_called_once_with(29)
        self.assertNotIn('private', log.getvalue())
        calls = conn.return_value.request.call_args_list
        self.assertEqual([0, 0, 313], [json.loads(c.args[2])['offset'] for c in calls if c.args[1].endswith('/getUpdates')])

    def test_config_ambiguous_binding_rejected(self):
        with tempfile.NamedTemporaryFile('w') as f:
            f.write('{"bot":"123:fake","host":"example.invalid","admins":[],"users":{"42":"' +
                    'a'*32 + '","42":"' + 'b'*32 + '"}}')
            f.flush()
            with self.assertRaises(ValueError):
                bot.config(f.name)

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

    @patch('bot.request', return_value=STATUS)
    def test_admin_pages_and_customer_keyboard(self, fetch):
        users = {str(n): f'{n:032x}' for n in range(100, 111)}
        cfg = dict(CFG, users=users, port=8443)
        uid = '110'
        for text in (bot.ADMIN_BUTTON, bot.USERS_BUTTON, '/users 2', '/status 110'):
            msg = message(100, text)
            self.assertNotIn(uid, bot.reply(cfg, msg))
            self.assertNotIn(bot.ADMIN_BUTTON, str(bot.keyboard(cfg, msg)))
        first = message(7, bot.USERS_BUTTON)
        second = message(7, '/users 2')
        self.assertIn('/users 2', str(bot.keyboard(cfg, first)))
        self.assertNotIn(uid, bot.reply(cfg, first))
        self.assertIn('/status ' + uid, bot.reply(cfg, second))
        self.assertNotIn(users[uid], bot.reply(cfg, second))
        self.assertIn('/users 1', str(bot.keyboard(cfg, second)))
        self.assertNotIn(uid, bot.reply(cfg, message(7, '/users 999')))
        fetch.assert_not_called()
        report = bot.reply(cfg, message(7, '/status 110'))
        self.assertIn(uid, report)
        self.assertNotIn(users[uid], report)
        fetch.assert_called_once_with('example.invalid:8443', '/sub/' + users[uid] + '.status.json')
        self.assertEqual('100', bot.reply(cfg, message(100, bot.ID_BUTTON)))
        self.assertIn('فعال', bot.reply(cfg, message(100, bot.STATUS_BUTTON)))

    @patch('bot.request')
    def test_untrusted_messages_and_invalid_port(self, fetch):
        for key in ('forward_origin', 'forward_from', 'sender_chat', 'via_bot'):
            self.assertIsNone(bot.reply(CFG, dict(message(7, '/status 42'), **{key: {}})))
        fetch.assert_not_called()
        for port in (False, 0, '443', 65536):
            with tempfile.NamedTemporaryFile('w') as f:
                json.dump(dict(CFG, port=port), f)
                f.flush()
                with self.assertRaises(ValueError):
                    bot.config(f.name)

    def test_config(self):
        with tempfile.NamedTemporaryFile('w') as f:
            json.dump(CFG, f)
            f.flush()
            self.assertEqual(bot.config(f.name), CFG)
            os.chmod(f.name, 0o644)
            with self.assertRaises(ValueError):
                bot.config(f.name)
