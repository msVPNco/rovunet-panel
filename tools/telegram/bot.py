"""Read-only Rovunet companion. Private chats and operator-bound accounts only."""
import datetime as dt
import http.client
import json
import os
import re
import stat
import sys
import time

UNAVAILABLE = "گزارش در دسترس نیست. کمی بعد دوباره امتحان کنید."
HELP = ("روونت | /status وضعیت، مصرف و انقضا\n/id شناسه برای اتصال حساب\n"
        "شناسه را به پشتیبانی بدهید. هرگز لینک اشتراک یا رمز را اینجا نفرستید.")


def config(path):
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
            raise ValueError
        c = json.load(f)
    if not re.fullmatch(r'[0-9]+:[\w-]+', c['bot'], re.ASCII):
        raise ValueError
    if not re.fullmatch(r'[A-Za-z0-9.-]+', c['host']):
        raise ValueError
    if not isinstance(c['users'], dict) or not isinstance(c['admins'], list):
        raise ValueError
    for uid in [*c['users'], *c['admins']]:
        if not re.fullmatch('[1-9][0-9]{0,15}', uid):
            raise ValueError
    tokens = list(c['users'].values())
    if len(set(tokens)) != len(tokens) or any(not re.fullmatch('[0-9a-f]{32}', t) for t in tokens):
        raise ValueError
    return c


def request(host, path, data=None):
    # Direct HTTPS only. Never follow redirects or log request targets.
    conn = http.client.HTTPSConnection(host, timeout=35 if data is not None else 6)
    try:
        if data is None:
            conn.request('GET', path)
        else:
            conn.request('POST', path, json.dumps(data), {'Content-Type': 'application/json'})
        res = conn.getresponse()
        limit = 1048576 if data is not None else 16384
        raw = res.read(limit + 1)
        if res.status != 200 or len(raw) > limit:
            raise ValueError
        return json.loads(raw)
    finally:
        conn.close()


def date(value):
    stamp = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if stamp.tzinfo is None:
        raise ValueError
    return stamp.astimezone(dt.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')


def amount(n):
    if type(n) is not int or not 0 <= n < 2**63:
        raise ValueError
    return f'{n / 2**30:.2f} GiB'


def report(s):
    if s['version'] != 1:
        raise ValueError
    state = {'active': 'فعال', 'expired': 'منقضی یا لغوشده',
             'limit_reached': 'اتمام حجم'}[s['account_status']]
    limit, used = s['limit_bytes'], s['used_bytes']
    lines = ['وضعیت در زمان گزارش: ' + state,
             'انقضا: ' + (date(s['expires_at']) if s['expires_at'] is not None else 'ثبت نشده'),
             'سقف: ' + (amount(limit) if limit is not None else 'بدون سقف')]
    if used is not None and s['metering_status'] in ('partial', 'complete'):
        lines.append('مصرف ثبت‌شده: ' + amount(used))
        if s['metering_status'] == 'partial':
            lines.append('مصرف ناقص است. مانده قطعی نیست.')
        elif limit is not None:
            lines.append('مانده در گزارش: ' + amount(max(0, limit - used)))
    else:
        lines.append('مصرف نامشخص است.')
    if s.get('sampled_at'):
        lines.append('سنجش: ' + date(s['sampled_at']))
    return '\n'.join(lines + ['گزارش: ' + date(s['generated_at'])])


def reply(c, msg):
    user = msg.get('from', {})
    chat = msg.get('chat', {})
    if (chat.get('type') != 'private' or not user.get('id') or user.get('is_bot')
            or user['id'] != chat.get('id') or 'forward_origin' in msg):
        return None
    uid = str(user['id'])
    admin = uid in c['admins']
    cmd = msg.get('text', '').strip()
    if cmd == '/id':
        return uid
    if admin and cmd == '/admin':
        return f"حساب‌های متصل: {len(c['users'])}\n/status 123 برای بررسی شناسهٔ تلگرام 123"
    if admin and re.fullmatch('/status [1-9][0-9]{0,15}', cmd):
        uid = cmd.split()[1]
    elif cmd != '/status':
        return HELP + ('\n/admin مدیریت' if admin else '')
    token = c['users'].get(uid)
    if not token:
        return 'حساب متصل نیست. برای اتصال /id را بزنید و با پشتیبانی تماس بگیرید.'
    try:
        return report(request(c['host'], '/sub/' + token + '.status.json'))
    except Exception:
        return UNAVAILABLE


def api(c, method, **data):
    result = request('api.telegram.org', '/bot' + c['bot'] + '/' + method, data)
    if not result['ok']:
        raise ValueError
    return result['result']


def run(c):
    offset = 0
    while True:
        try:
            updates = api(c, 'getUpdates', offset=offset, timeout=25, limit=10,
                          allowed_updates=['message'])
            for update in updates:
                offset = update['update_id'] + 1
                msg = update.get('message', {})
                answer = reply(c, msg)
                if answer:
                    api(c, 'sendMessage', chat_id=msg['chat']['id'], text=answer,
                        protect_content=True)
        except Exception:
            print('Telegram request failed. Retrying polling.', file=sys.stderr)
            time.sleep(5)


if __name__ == '__main__':
    try:
        settings = config(sys.argv[1])
    except Exception:
        sys.exit('Check private configuration file and permissions.')
    run(settings)
