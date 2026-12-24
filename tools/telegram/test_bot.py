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

    @patch('bot.request', side_effect=ValueError('secret'))
    def test_error(self, fetch):
        self.assertEqual(bot.UNAVAILABLE, bot.reply(CFG, message(42, '/status')))

    def test_config(self):
        with tempfile.NamedTemporaryFile('w') as f:
            json.dump(CFG, f)
            f.flush()
            self.assertEqual(bot.config(f.name), CFG)
            os.chmod(f.name, 0o644)
            with self.assertRaises(ValueError):
                bot.config(f.name)
