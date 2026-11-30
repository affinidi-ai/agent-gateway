"""Self-tests for env.py; run.sh runs them before it writes a gateway env."""

import argparse
import contextlib
import io
import sys
import unittest

from unittest import mock

import env

REQUIRED = {
    '--dir': 'env',
    '--binary': 'agent-gateway',
    '--inbound-port': '18080',
    '--outbound-port': '18081',
    '--agent-url': 'http://127.0.0.1:19000',
    '--accepted-versions': '1.0',
    '--direct-line-url': 'http://127.0.0.1:19002/v3/directline',
}


def parse(**overrides: str) -> argparse.Namespace:
    arguments = REQUIRED | {f'--{name.replace("_", "-")}': value for name, value in overrides.items()}
    with mock.patch.object(sys, 'argv', ['env.py', *(part for pair in arguments.items() for part in pair)]):
        return env.parse_args()


class LoopbackUrl(unittest.TestCase):
    def test_an_http_url_on_a_loopback_address_is_kept_as_given(self):
        for url in ('http://127.0.0.1:19000', 'http://127.0.0.1:19002/v3/directline', 'http://127.0.0.1', 'http://[::1]:19000'):
            with self.subTest(url=url):
                self.assertEqual(env.loopback_url(url), url)

    def test_any_other_url_is_refused(self):
        refused = (
            'http://192.0.2.10:19000',
            'http://0.0.0.0:19000',
            'http://localhost:19000',
            'http://127.0.0.1.example.com:19000',
            'http://127.0.0.1@example.com:19000',
            'http://example.com@127.0.0.1:19000',
            'http://:@127.0.0.1:19000',
            'http://2130706433:19000',
            'https://127.0.0.1:19000',
            'file://127.0.0.1/etc/passwd',
            'http://127.0.0.1:port',
            'http://[::1',
            '127.0.0.1:19000',
            'http://',
            '',
        )
        for url in refused:
            with self.subTest(url=url), self.assertRaises(argparse.ArgumentTypeError):
                env.loopback_url(url)


class Arguments(unittest.TestCase):
    def test_the_urls_run_sh_passes_are_accepted(self):
        args = parse()
        self.assertEqual(args.agent_url, REQUIRED['--agent-url'])
        self.assertEqual(args.direct_line_url, REQUIRED['--direct-line-url'])

    def test_a_url_off_loopback_stops_the_parse(self):
        for name in ('agent_url', 'direct_line_url'):
            stderr = io.StringIO()
            with self.subTest(name=name), contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as stopped:
                    parse(**{name: 'http://192.0.2.10:19000'})
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn(f'--{name.replace("_", "-")}', stderr.getvalue())
                self.assertIn('192.0.2.10', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
