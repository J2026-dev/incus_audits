"""No-echo multiline PEM input, using synthetic text only (no real secrets)."""
from contextlib import nullcontext, redirect_stdout, redirect_stderr
from io import StringIO
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from deploy import network, wizard


class PasteInput(unittest.TestCase):
    def test_multiline_and_dot_delimiter_preserve_pem_and_next_field(self):
        source = StringIO('\n-----BEGIN CERTIFICATE-----\r\nYWJj\r\n-----END CERTIFICATE-----\r\n.\nnext\n.\n')
        self.assertEqual(wizard._pem_block(source), '\n-----BEGIN CERTIFICATE-----\r\nYWJj\r\n-----END CERTIFICATE-----\r\n')
        self.assertEqual(wizard._pem_block(source), 'next\n')
        self.assertEqual(wizard._pem_block(StringIO('.\n')), '')

    def test_eof_oversize_and_delimiter_are_bounded(self):
        with self.assertRaises(EOFError):
            wizard._pem_block(StringIO('unfinished'))
        with self.assertRaisesRegex(SystemExit, '128 KiB'):
            wizard._pem_block(StringIO('x' * (network.PEM_LIMIT + 1)))
        with self.assertRaisesRegex(SystemExit, '128 KiB'):
            wizard._pem_block(StringIO(('a\n' * (network.PEM_LIMIT // 2)) + 'a\n.\n'))
        text = 'x' * (network.PEM_LIMIT - 1) + '\n'
        self.assertEqual(wizard._pem_block(StringIO(text + '.\n')), text)

    def terminal(self, body):
        source, terminal = StringIO(body), StringIO()
        source.isatty = terminal.isatty = lambda: True
        source.fileno = lambda: 7
        original = [0, 0, 0, 15, 0, 0, []]
        module = SimpleNamespace(ICANON=16, ISIG=32, ECHO=1, ECHONL=2, TCSAFLUSH=2,
                                 error=RuntimeError, tcgetattr=Mock(return_value=original), tcsetattr=Mock())
        return source, terminal, original, module

    def test_one_no_echo_session_and_restore_without_logging(self):
        source, terminal, original, module = self.terminal('synthetic-cert\n.\nsynthetic-private-key\n.\n')
        logs = StringIO()
        with (patch.dict(sys.modules, termios=module), redirect_stdout(logs), redirect_stderr(logs),
              patch('builtins.open', side_effect=[nullcontext(source), nullcontext(terminal)])):
            self.assertEqual(wizard.paste_certificates(), ('synthetic-cert\n', 'synthetic-private-key\n'))
        self.assertEqual(module.tcsetattr.call_count, 2)
        hidden = module.tcsetattr.call_args_list[0].args[2]
        self.assertEqual(hidden[3] & (module.ECHO | module.ECHONL), 0)
        self.assertEqual(hidden[3] & (module.ICANON | module.ISIG), module.ICANON | module.ISIG)
        module.tcsetattr.assert_called_with(7, module.TCSAFLUSH, original)
        self.assertEqual(original[3], 15)
        self.assertNotIn('synthetic-private-key', logs.getvalue() + terminal.getvalue())
        self.assertEqual(terminal.getvalue().count('已接收。'), 2)

    def test_signal_handlers_restore_even_after_cancellation(self):
        names = ('SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT', 'SIGTSTP')
        previous = {getattr(signal, name): signal.getsignal(getattr(signal, name))
                    for name in names if hasattr(signal, name)}
        with self.assertRaises(KeyboardInterrupt), wizard._paste_signals():
            handler = signal.getsignal(signal.SIGTERM)
            self.assertTrue(callable(handler))
            handler(signal.SIGTERM, None)
        self.assertEqual({sig: signal.getsignal(sig) for sig in previous}, previous)

    def test_cancellation_eof_and_overflow_restore_tty(self):
        for error in (KeyboardInterrupt, EOFError, UnicodeError, OSError, SystemExit('oversized')):
            with self.subTest(error=error):
                source, terminal, original, module = self.terminal('')
                with (patch.dict(sys.modules, termios=module),
                      patch('builtins.open', side_effect=[nullcontext(source), nullcontext(terminal)]),
                      patch.object(wizard, '_pem_block', side_effect=error), self.assertRaises(SystemExit)):
                    wizard.paste_certificates()
                module.tcsetattr.assert_called_with(7, module.TCSAFLUSH, original)

    def test_no_terminal_or_failed_echo_control_never_falls_back_to_stdin(self):
        with (patch('builtins.open', side_effect=OSError), patch('builtins.input') as ordinary,
              self.assertRaisesRegex(SystemExit, '无回显终端')):
            wizard.paste_certificates()
        ordinary.assert_not_called()
        for tty, failure in ((False, None), (True, RuntimeError)):
            source, terminal, original, module = self.terminal('unused\n.\n')
            source.isatty = lambda: tty
            module.tcsetattr.side_effect = failure
            with (patch.dict(sys.modules, termios=module),
                  patch('builtins.open', side_effect=[nullcontext(source), nullcontext(terminal)]),
                  patch.object(wizard, '_pem_block') as read, self.assertRaisesRegex(SystemExit, '无回显终端')):
                wizard.paste_certificates()
            read.assert_not_called()


@unittest.skipUnless(os.name == 'posix', 'requires a real POSIX controlling TTY')
class RealPasteTTY(unittest.TestCase):
    def test_no_echo_and_restore_on_success_interrupt_eof_and_overflow(self):
        import pty
        import select
        import termios
        code = """
import fcntl, termios
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
from deploy.wizard import paste_certificates
try:
    cert, key = paste_certificates()
    assert cert == 'synthetic-cert\\n' and key == 'synthetic-private-key\\n'
    print('PASTE_OK', flush=True)
except SystemExit:
    print('PASTE_CANCELLED', flush=True)
"""
        for action in ('success', 'interrupt', 'eof', 'overflow', 'terminate', 'suspend', 'quit'):
            with self.subTest(action=action):
                master, slave = pty.openpty()
                original = termios.tcgetattr(slave)
                child = subprocess.Popen([sys.executable, '-B', '-c', code], stdin=slave, stdout=slave,
                                         stderr=slave, start_new_session=True,
                                         cwd=Path(__file__).resolve().parents[1], close_fds=True)
                output = bytearray()
                def until(marker):
                    deadline = time.monotonic() + 12
                    while marker not in output:
                        self.assertLess(time.monotonic(), deadline, 'TTY prompt timed out')
                        readable, _, _ = select.select([master], [], [], 0.1)
                        if readable:
                            data = os.read(master, 65536)
                            self.assertTrue(data, 'TTY unexpectedly closed')
                            output.extend(data)
                try:
                    until('Ctrl+C'.encode())
                    self.assertEqual(termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ECHONL), 0)
                    if action == 'interrupt':
                        os.write(master, b'\x03')
                    elif action in ('terminate', 'suspend', 'quit'):
                        child.send_signal({'terminate': signal.SIGTERM, 'suspend': signal.SIGTSTP,
                                           'quit': signal.SIGQUIT}[action])
                    elif action == 'eof':
                        os.write(master, b'\x04')
                    elif action == 'overflow':
                        for _ in range(network.PEM_LIMIT // 1024 + 1):
                            os.write(master, b'x' * 1023 + b'\n')
                    else:
                        os.write(master, b'synthetic-cert\n.\n')
                        until('未加密私钥'.encode())
                        self.assertEqual(termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ECHONL), 0)
                        os.write(master, b'synthetic-private-key\n.\n')
                    until(b'PASTE_OK' if action == 'success' else b'PASTE_CANCELLED')
                    self.assertEqual(child.wait(timeout=5), 0)
                    self.assertEqual(termios.tcgetattr(slave), original)
                    self.assertNotIn(b'synthetic-cert', output)
                    self.assertNotIn(b'synthetic-private-key', output)
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=5)
                    os.close(master)
                    os.close(slave)
