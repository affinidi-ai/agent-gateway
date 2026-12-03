"""Self-tests for the check in probes.py that the agent card leads to the entry point it was fetched from."""

import contextlib
import io
import json
import sys
import tempfile
import unittest

from pathlib import Path
from unittest import mock

# probes.py runs under the suite's interpreter, which has httpx and grpcio. These
# tests run before the suite is installed and make no call, so both are stand-ins.
with mock.patch.dict(sys.modules, {'grpc': mock.MagicMock(), 'httpx': mock.MagicMock()}):
    import probes

ENTRY_POINT = 'http://127.0.0.1:18870/conformance/a2a'
TEST_AGENT = 'http://127.0.0.1:18860'


def modern_card(*interfaces: tuple[str, str]) -> dict:
    return {'supportedInterfaces': [{'protocolBinding': binding, 'url': url} for binding, url in interfaces]}


def legacy_card(url: str, *additional: tuple[str, str], preferred: str = 'JSONRPC') -> dict:
    return {
        'url': url,
        'preferredTransport': preferred,
        'additionalInterfaces': [{'transport': transport, 'url': other} for transport, other in additional],
    }


class EntryPointFault(unittest.TestCase):
    def test_a_card_whose_json_rpc_interface_is_the_entry_point_has_no_fault(self):
        cards = {
            'modern': modern_card(('JSONRPC', ENTRY_POINT), ('HTTP+JSON', ENTRY_POINT), ('GRPC', ENTRY_POINT)),
            'modern, slash on the card': modern_card(('JSONRPC', f'{ENTRY_POINT}/')),
            'legacy': legacy_card(ENTRY_POINT, ('GRPC', ENTRY_POINT)),
            'legacy, slash on the card': legacy_card(f'{ENTRY_POINT}/'),
            'legacy, no preferred transport': {'url': ENTRY_POINT},
            'legacy, another transport preferred elsewhere': legacy_card(TEST_AGENT, ('JSONRPC', ENTRY_POINT), preferred='GRPC'),
            'a path under the entry point': modern_card(('JSONRPC', f'{ENTRY_POINT}/rpc')),
            'legacy, a path under the entry point': legacy_card(f'{ENTRY_POINT}/rpc/'),
            'a query': modern_card(('JSONRPC', f'{ENTRY_POINT}?to={TEST_AGENT}')),
            'dots inside a segment': modern_card(('JSONRPC', f'{ENTRY_POINT}/v1.0/.well-known/..rpc')),
            'dots in a query': modern_card(('JSONRPC', f'{ENTRY_POINT}?next=/../a2a-full')),
            'host in another case': modern_card(('JSONRPC', 'HTTP://LOCALHOST:18870/conformance/a2a')),
        }
        for name, card in cards.items():
            entry_point = 'http://localhost:18870/conformance/a2a' if 'case' in name else ENTRY_POINT
            with self.subTest(name):
                self.assertEqual(probes.entry_point_fault(card, entry_point), '')

    def test_a_slash_on_the_entry_point_is_not_a_fault(self):
        self.assertEqual(probes.entry_point_fault(legacy_card(TEST_AGENT), f'{TEST_AGENT}/'), '')
        self.assertEqual(probes.entry_point_fault(legacy_card(f'{TEST_AGENT}/'), TEST_AGENT), '')

    def test_a_json_rpc_interface_anywhere_else_is_named(self):
        elsewhere = {
            'the test agent': TEST_AGENT,
            'another port': 'http://127.0.0.1:18871/conformance/a2a',
            'another host': 'http://localhost:18870/conformance/a2a',
            'a path that only starts the same': 'http://127.0.0.1:18870/conformance/a2a-full',
            'a path under one that only starts the same': f'{ENTRY_POINT}-proxy/rpc',
            'a path that climbs out': f'{ENTRY_POINT}/../a2a-full',
            'a path that climbs out at its end': f'{ENTRY_POINT}/rpc/..',
            'a path that climbs out, encoded': f'{ENTRY_POINT}/%2e%2E/a2a-full',
            'a path with a dot segment': f'{ENTRY_POINT}/./rpc',
            'an encoded slash in the path': 'http://127.0.0.1:18870/conformance%2fa2a/rpc',
            'a path above': 'http://127.0.0.1:18870/conformance',
            'the root': 'http://127.0.0.1:18870',
            'another scheme': 'https://127.0.0.1:18870/conformance/a2a',
            'no port': 'http://127.0.0.1/conformance/a2a',
            'a port that is no number': 'http://127.0.0.1:port/conformance/a2a',
            'empty': '',
            'a number': 5,
            'nothing': None,
        }
        for name, url in elsewhere.items():
            for shape, card in (('modern', modern_card(('JSONRPC', url))), ('legacy', legacy_card(url))):
                with self.subTest(name, shape=shape):
                    fault = probes.entry_point_fault(card, ENTRY_POINT)
                    self.assertIn(repr(url), fault)
                    self.assertIn(ENTRY_POINT, fault)

    def test_one_json_rpc_interface_of_several_elsewhere_is_named(self):
        card = modern_card(('JSONRPC', ENTRY_POINT), ('JSONRPC', TEST_AGENT))
        fault = probes.entry_point_fault(card, ENTRY_POINT)
        self.assertIn(repr(TEST_AGENT), fault)
        self.assertNotIn(repr(ENTRY_POINT), fault)
        legacy = legacy_card(ENTRY_POINT, ('JSONRPC', TEST_AGENT))
        self.assertIn(repr(TEST_AGENT), probes.entry_point_fault(legacy, ENTRY_POINT))
        first = modern_card(('JSONRPC', TEST_AGENT), ('JSONRPC', ENTRY_POINT))
        self.assertIn(repr(TEST_AGENT), probes.entry_point_fault(first, ENTRY_POINT))

    def test_a_test_agent_at_the_root_of_its_address_may_serve_under_any_path(self):
        for url in (TEST_AGENT, f'{TEST_AGENT}/', f'{TEST_AGENT}/a2a/jsonrpc'):
            with self.subTest(url=url):
                self.assertEqual(probes.entry_point_fault(modern_card(('JSONRPC', url)), TEST_AGENT), '')
                self.assertEqual(probes.entry_point_fault(legacy_card(url), f'{TEST_AGENT}/'), '')

    def test_another_binding_elsewhere_is_not_this_fault(self):
        card = modern_card(('JSONRPC', ENTRY_POINT), ('HTTP+JSON', TEST_AGENT), ('GRPC', '127.0.0.1:18861'))
        self.assertEqual(probes.entry_point_fault(card, ENTRY_POINT), '')

    def test_a_card_with_no_json_rpc_interface_is_a_fault(self):
        for name, card in {
            'modern': modern_card(('HTTP+JSON', ENTRY_POINT)),
            'modern, none listed': modern_card(),
            'legacy': legacy_card(ENTRY_POINT, preferred='GRPC'),
        }.items():
            with self.subTest(name):
                self.assertIn('no JSONRPC interface', probes.entry_point_fault(card, ENTRY_POINT))


def run_main(card: object, probe: mock.Mock, out: Path) -> tuple[object, str]:
    """Run main() on a fetched card; returns its exit status (None when it returns) and what it printed."""
    response = mock.Mock()
    response.raise_for_status.return_value.json.return_value = card
    printed = io.StringIO()
    with (
        mock.patch.object(sys, 'argv', ['probes.py', '--url', ENTRY_POINT, '--out', str(out)]),
        mock.patch.object(probes.httpx, 'get', return_value=response) as get,
        mock.patch.dict(probes.PROBES, {'harness.x::y': probe}, clear=True),
        contextlib.redirect_stdout(printed),
    ):
        try:
            probes.main()
            status = None
        except SystemExit as stopped:
            status = stopped.code
    get.assert_called_once()
    assert get.call_args.args == (f'{ENTRY_POINT}/.well-known/agent-card.json',), get.call_args
    return status, printed.getvalue()


class Main(unittest.TestCase):
    def setUp(self):
        self.out = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'probes.json'
        self.probe = mock.Mock(return_value=(True, 'fine'))

    def test_a_card_that_leads_to_the_entry_point_is_probed(self):
        card = modern_card(('JSONRPC', ENTRY_POINT))
        status, _ = run_main(card, self.probe, self.out)
        self.assertIsNone(status)
        self.probe.assert_called_once_with(card)
        self.assertEqual(json.loads(self.out.read_text()), [{'test': 'harness.x::y', 'outcome': 'pass', 'message': 'fine'}])

    def test_a_card_that_leads_elsewhere_stops_before_any_probe(self):
        status, printed = run_main(modern_card(('JSONRPC', TEST_AGENT)), self.probe, self.out)
        self.assertEqual(status, probes.OFF_ENTRY_POINT)
        self.assertEqual(status, 3)
        self.probe.assert_not_called()
        self.assertFalse(self.out.exists())
        self.assertIn(repr(TEST_AGENT), printed)
        self.assertIn(ENTRY_POINT, printed)

    def test_a_card_that_is_no_object_stops_the_same_way(self):
        for card in ([], 'card', None, {'supportedInterfaces': 'JSONRPC'}, {'supportedInterfaces': ['JSONRPC']}):
            with self.subTest(card=card):
                status, _ = run_main(card, self.probe, self.out)
                self.assertEqual(status, probes.OFF_ENTRY_POINT)
                self.probe.assert_not_called()
                self.assertFalse(self.out.exists())


if __name__ == '__main__':
    unittest.main()
