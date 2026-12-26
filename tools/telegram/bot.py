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
SUBSCRIPTION = re.compile(r'(?P<prefix>/(?:v2/)?sub/)(?P<token>[0-9a-f]{32})(?:\.windows)?\.json')


class HTTPStatusError(ValueError):
    def __init__(self, status):
        super().__init__('HTTPS request rejected')
        self.status = status


def subscription(binding):
    if re.fullmatch('[0-9a-f]{32}', binding):
        return binding, '/sub/' + binding + '.status.json', 1
    match = SUBSCRIPTION.fullmatch(binding)
    if match is None:
        raise ValueError
    prefix, token = match.group('prefix', 'token')
    return token, prefix + token + '.status.json', 2 if prefix == '/v2/sub/' else 1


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
    tokens = [subscription(binding)[0] for binding in c['users'].values()]
    if len(set(tokens)) != len(tokens):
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
        if res.status != 200:
            raise HTTPStatusError(res.status)
        limit = 1048576 if data is not None else 16384
        raw = res.read(limit + 1)
        if len(raw) > limit:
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


def report(s, version=1):
    if type(s['version']) is not int or s['version'] != version:
        raise ValueError
    state = {'active': 'فعال', 'expired': 'منقضی یا لغوشده',
             'limit_reached': 'اتمام حجم', 'hold': 'معلق',
             'archived': 'بایگانی‌شده'}[s['account_status']]
    limit = s['limit_bytes']
    expiry_at = s['expires_at']
    pending = None
    if version == 2:
        limit_kind = s['limit_kind']
        if limit_kind == 'finite':
            quota = amount(limit)
            if limit == 0:
                raise ValueError('invalid finite limit')
        else:
            if limit is not None:
                raise ValueError('inconsistent limit')
            quota = {'unknown': 'نامشخص', 'unlimited': 'بدون سقف'}[limit_kind]
        if s['expiry_kind'] == 'at':
            expiry = date(expiry_at)
        else:
            if expiry_at is not None:
                raise ValueError('inconsistent expiry')
            expiry = {'none': 'بدون تاریخ انقضا', 'unknown': 'نامشخص'}[s['expiry_kind']]
        metering = {
            ('partial', 'accounted_lower_bound'): 'partial',
            ('not_metered', 'none'): 'not_metered',
            ('unavailable', 'unknown'): 'unavailable',
        }[(s['coverage'], s['measurement'])]
        used = s['confirmed_bytes']
        pending = s['pending_bytes']
    else:
        quota = amount(limit) if limit is not None else 'بدون سقف'
        expiry = date(expiry_at) if expiry_at is not None else 'ثبت نشده'
        used = s['used_bytes']
        metering = s['metering_status']
    lines = ['وضعیت در زمان گزارش: ' + state,
             'انقضا: ' + expiry,
             'سقف: ' + quota]
    if used is not None and metering in ('partial', 'complete'):
        label = 'مصرف تأییدشده: ' if version == 2 else 'مصرف ثبت‌شده: '
        lines.append(label + amount(used))
        if metering == 'partial':
            if pending is not None:
                pending_amount = amount(pending)
                if pending > 0:
                    lines.append('در انتظار ثبت نهایی: ' + pending_amount)
            lines.append('مصرف ناقص است. مانده قطعی نیست.')
        elif limit is not None:
            lines.append('مانده در گزارش: ' + amount(max(0, limit - used)))
    elif metering == 'not_metered':
        lines.append('مصرف این حساب اندازه‌گیری نمی‌شود.')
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
    binding = c['users'].get(uid)
    if not binding:
        return 'حساب متصل نیست. برای اتصال /id را بزنید و با پشتیبانی تماس بگیرید.'
    try:
        _, path, version = subscription(binding)
        return report(request(c['host'], path), version)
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
                msg = update.get('message', {})
                answer = reply(c, msg)
                if answer:
                    try:
                        api(c, 'sendMessage', chat_id=msg['chat']['id'], text=answer,
                            protect_content=True)
                    except HTTPStatusError as err:
                        if err.status not in (400, 403):
                            raise
                        # A permanently rejected reply must not stall later messages.
                        print('Telegram rejected a reply.', file=sys.stderr)
                # Polling with a higher offset acknowledges this update.
                offset = update['update_id'] + 1
        except Exception:
            print('Telegram request failed. Retrying polling.', file=sys.stderr)
            time.sleep(5)


if __name__ == '__main__':
    try:
        settings = config(sys.argv[1])
    except Exception:
        sys.exit('Check private configuration file and permissions.')
    run(settings)
