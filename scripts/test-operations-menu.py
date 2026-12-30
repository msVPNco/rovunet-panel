#!/usr/bin/env python3
"""Exercise the installed panel's normal terminal menus in a disposable sandbox."""

import argparse
import os
from pathlib import Path
import pty
import select
import signal
import time


def drive(panel):
    child, terminal = pty.fork()
    if child == 0:
        os.environ['ROVUNET_LANG'] = 'English'
        os.execv(panel, [panel])

    pending = bytearray()

    def expect(prompt):
        target = prompt.encode()
        deadline = time.monotonic() + 15
        while target not in pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([terminal], [], [], remaining)[0]:
                raise AssertionError(f'Prompt missing: {prompt!r}; terminal tail: {pending[-2000:]!r}')
            received = os.read(terminal, 8192)
            if not received:
                raise AssertionError(f'Panel closed before {prompt!r}')
            pending.extend(received)
        end = pending.index(target) + len(target)
        result = pending[:end].decode(errors='replace')
        del pending[:end]
        return result

    def send(line):
        os.write(terminal, (line + '\n').encode())

    def open_users():
        expect('Choice:')
        send('3')
        return expect('Choice [0]:')

    try:
        menu = open_users()
        assert menu.count('Donate a Free connection') == 1, menu
        assert 'OpenVPN' not in menu and 'Export Free' not in menu, menu
        send('3')
        expect('[y/N]')
        send('n')
        expect('Press Enter')
        send('')

        open_users()
        send('3')
        expect('[y/N]')
        send('yes')
        expect('Free publisher authorization is missing')
        expect('Press Enter')
        send('')

        expect('Choice:')
        send('4')
        assert '10) Telegram bot' in expect('Choice:')
        send('10')
        bot = expect('Choice [0]:')
        for label in ('Set up', 'Check the bot connection', 'Add a manager',
                      'Link a customer', 'Unlink a customer', 'Stop the bot'):
            assert label in bot, bot
        send('0')
        expect('Choice:')
        send('0')
        expect('Choice:')
        send('0')

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            pid, status = os.waitpid(child, os.WNOHANG)
            if pid:
                child = None
                assert os.waitstatus_to_exitcode(status) == 0
                break
            time.sleep(.025)
        else:
            raise AssertionError('The panel did not exit after choosing 0')
    finally:
        os.close(terminal)
        if child:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--panel', type=Path, required=True)
    parser.add_argument('--config-dir', type=Path, required=True)
    args = parser.parse_args()
    config_dir = args.config_dir.resolve(strict=True)
    mounts = (line.split(' - ', 1) for line in Path('/proc/self/mountinfo').read_text().splitlines())
    disposable = any(before.split()[4] == str(config_dir) and after.split()[0] == 'tmpfs'
                     for before, after in mounts)
    if os.geteuid() != 0 or config_dir != Path('/etc/rovunet') or not disposable or any(config_dir.iterdir()):
        parser.error('run as root with a fresh tmpfs at /etc/rovunet inside an isolated test environment')

    config = config_dir/'config.json'
    fixture = b'{"listen":{},"tunnels":[],"backends":[],"route":{},"server_id":"abababababababababababababababab"}\n'
    config.touch(mode=0o600, exist_ok=False)
    config.write_bytes(fixture)
    drive(args.panel.resolve(strict=True))
    assert config.read_bytes() == fixture, 'an unconfirmed donation changed the panel configuration'
    assert not (config_dir/'free-donation').exists(), 'an unconfirmed donation created local state'
    assert not Path('/etc/rovunet-telegram/bot.json').exists(), 'opening the bot menu created a configuration'
    print('Users and Maintenance menus passed: one donation, safe cancellation, no OpenVPN controls, bot tools present.')


if __name__ == '__main__':
    main()
