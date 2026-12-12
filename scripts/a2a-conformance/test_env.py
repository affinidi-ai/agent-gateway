"""Self-tests for env.py; run.sh runs them before it writes a gateway env."""

import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

from pathlib import Path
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


class Scratch(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def folder(self, *entries: str, name: str = 'env') -> Path:
        """A folder holding the named entries; a name that ends in a slash is a folder with a file in it."""
        folder = self.scratch / name
        folder.mkdir()
        for entry in entries:
            if entry.endswith('/'):
                (folder / entry).mkdir()
                (folder / entry / 'kept.txt').write_text('kept')
            else:
                (folder / entry).write_text('kept')
        return folder

    def refusal(self, folder: Path) -> str:
        with self.assertRaises(argparse.ArgumentTypeError) as refused:
            env.replaceable_dir(str(folder))
        return str(refused.exception)


class ReplaceableDir(Scratch):
    def test_a_missing_folder_is_accepted_as_its_resolved_path(self):
        with contextlib.chdir(self.scratch):
            self.assertEqual(env.replaceable_dir('missing/env'), self.scratch / 'missing' / 'env')

    def test_an_empty_folder_is_accepted(self):
        self.assertEqual(env.replaceable_dir(str(self.folder())), self.scratch / 'env')

    def test_an_env_this_script_wrote_is_accepted(self):
        written = (('config/', 'backup-key-var', 'targets.json'), ('config/', 'backup-key-var'), ('backup-key-var',))
        for number, entries in enumerate(written):
            with self.subTest(entries=entries):
                folder = self.folder(*entries, name=f'env-{number}')
                self.assertEqual(env.replaceable_dir(str(folder)), folder)

    def test_an_env_that_holds_only_an_empty_config_folder_is_accepted(self):
        folder = self.folder()
        (folder / 'config').mkdir()
        self.assertEqual(env.replaceable_dir(str(folder)), folder)

    def test_a_folder_that_holds_anything_else_is_refused_by_name(self):
        others = (('notes.txt',), ('src/',), ('.git/',), ('config/', 'backup-key-var', 'targets.json', 'run/'))
        for number, entries in enumerate(others):
            with self.subTest(entries=entries):
                folder = self.folder(*entries, name=f'env-{number}')
                refusal = self.refusal(folder)
                self.assertIn(str(folder), refusal)
                self.assertIn(entries[-1].rstrip('/'), refusal)

    def test_a_folder_without_the_backup_key_file_is_refused(self):
        unmarked = (('config/',), ('targets.json',), ('config/', 'targets.json'))
        for number, entries in enumerate(unmarked):
            with self.subTest(entries=entries):
                folder = self.folder(*entries, name=f'env-{number}')
                refusal = self.refusal(folder)
                self.assertIn(str(folder), refusal)
                self.assertIn('no backup-key-var file', refusal)
                self.assertIn('remove it yourself', refusal)

    def test_a_folder_that_holds_only_a_file_named_config_is_refused(self):
        self.assertIn('Not a directory', self.refusal(self.folder('config')))

    def test_the_refusal_names_three_entries_and_counts_the_rest(self):
        listings = {
            3: ': file-0, file-1, file-2',
            4: ': file-0, file-1, file-2 and 1 more',
            40: ': file-00, file-01, file-02 and 37 more',
        }
        for count, ending in listings.items():
            with self.subTest(count=count):
                width = len(str(count - 1))
                folder = self.folder(*(f'file-{number:0{width}}' for number in range(count)), name=f'env-{count}')
                self.assertTrue(self.refusal(folder).endswith(ending), self.refusal(folder))

    def test_a_link_is_judged_by_the_folder_it_leads_to(self):
        link = self.scratch / 'link'
        link.symlink_to(self.folder('notes.txt'), target_is_directory=True)
        self.assertIn('notes.txt', self.refusal(link))

    @unittest.skipIf(os.geteuid() == 0, 'root lists a folder it has no permission on')
    def test_a_folder_that_cannot_be_listed_is_refused(self):
        folder = self.folder('notes.txt')
        folder.chmod(0o000)
        self.addCleanup(folder.chmod, 0o700)
        self.assertIn('Permission denied', self.refusal(folder))

    def test_a_file_is_refused(self):
        file = self.scratch / 'env'
        file.write_text('kept')
        refusal = self.refusal(file)
        self.assertIn(str(file), refusal)
        self.assertIn('Not a directory', refusal)


class Arguments(Scratch):
    def test_the_urls_run_sh_passes_are_accepted(self):
        args = parse(dir=str(self.scratch / 'env'))
        self.assertEqual(args.agent_url, REQUIRED['--agent-url'])
        self.assertEqual(args.direct_line_url, REQUIRED['--direct-line-url'])

    def test_a_url_off_loopback_stops_the_parse(self):
        for name in ('agent_url', 'direct_line_url'):
            stderr = io.StringIO()
            with self.subTest(name=name), contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as stopped:
                    parse(dir=str(self.scratch / 'env'), **{name: 'http://192.0.2.10:19000'})
                self.assertEqual(stopped.exception.code, 2)
                self.assertIn(f'--{name.replace("_", "-")}', stderr.getvalue())
                self.assertIn('192.0.2.10', stderr.getvalue())

    def test_a_folder_that_holds_anything_else_stops_the_parse(self):
        folder = self.folder('config/', 'notes.txt')
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as stopped:
            parse(dir=str(folder))
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn('--dir', stderr.getvalue())
        self.assertIn('notes.txt', stderr.getvalue())


class GatewayConfig(Scratch):
    def test_the_example_mcp_issuer_is_left_out_since_the_harness_replaces_its_listeners(self):
        example = json.loads((env.REPO / 'config' / 'examples' / 'gateway.example.json').read_text())
        self.assertIn('mcp_issuer', example['sts'])
        config = env.gateway_config(parse(dir=str(self.scratch / 'env')), 'http://127.0.0.1:18080', 'http://127.0.0.1:18081')
        self.assertNotIn('mcp_issuer', config['sts'])
        self.assertEqual(config['sts']['id_jag_max_lifetime_secs'], example['sts']['id_jag_max_lifetime_secs'])


def write_env(folder: Path, stop_at: int = 0) -> list[Path]:
    """Run main() on the folder and return where it ran its commands.

    The gateway binary and the certificate script are commands 1 and 2, and stop_at fails one.
    """
    ran_in = []

    def run(command: list, cwd: Path, **_: object) -> mock.Mock:
        ran_in.append(cwd)
        if len(ran_in) == stop_at:
            raise subprocess.CalledProcessError(1, command)
        return mock.Mock(stdout='backup_encryption_key = "env://AG_BACKUP_ENCRYPTION_KEY"\n')

    arguments = REQUIRED | {'--dir': str(folder)}
    with (
        mock.patch.object(sys, 'argv', ['env.py', *(part for pair in arguments.items() for part in pair)]),
        mock.patch.object(env.subprocess, 'run', run),
        contextlib.redirect_stdout(io.StringIO()),
        contextlib.redirect_stderr(io.StringIO()),
    ):
        env.main()
    return ran_in


def entries(folder: Path) -> list[str]:
    return sorted(path.name for path in folder.iterdir())


class Main(Scratch):
    def test_an_env_holds_the_entries_the_check_knows(self):
        folder = self.scratch / 'env'
        self.assertEqual(write_env(folder), [folder, folder])
        self.assertEqual(entries(folder), sorted(env.ENV_ENTRIES))
        self.assertEqual((folder / 'backup-key-var').read_text(), 'AG_BACKUP_ENCRYPTION_KEY')
        self.assertTrue((folder / 'config' / '_storage' / 'agent_surfaces' / 'conformance-a2a.json').is_file())

    def test_an_env_it_wrote_is_replaced_whole(self):
        folder = self.scratch / 'env'
        write_env(folder)
        stale = folder / 'config' / '_storage' / 'agent_surfaces' / 'stale.json'
        stale.write_text('{}')
        write_env(folder)
        self.assertFalse(stale.exists())
        self.assertEqual(entries(folder), sorted(env.ENV_ENTRIES))

    def test_an_env_reached_through_a_link_is_replaced_and_the_link_kept(self):
        folder = self.scratch / 'env'
        link = self.scratch / 'link'
        link.symlink_to(folder, target_is_directory=True)
        write_env(folder)
        stale = folder / 'config' / 'stale.json'
        stale.write_text('{}')
        write_env(link)
        self.assertTrue(link.is_symlink())
        self.assertFalse(stale.exists())
        self.assertEqual(entries(folder), sorted(env.ENV_ENTRIES))

    def test_a_write_that_stops_part_way_leaves_a_folder_the_next_write_replaces(self):
        left = {1: ['config'], 2: ['backup-key-var', 'config']}
        for stop_at, expected in left.items():
            with self.subTest(stop_at=stop_at):
                folder = self.scratch / f'env-{stop_at}'
                with self.assertRaises(subprocess.CalledProcessError):
                    write_env(folder, stop_at=stop_at)
                self.assertEqual(entries(folder), expected)
                write_env(folder)
                self.assertEqual(entries(folder), sorted(env.ENV_ENTRIES))

    def test_the_backup_key_file_is_written_before_anything_in_the_config_folder(self):
        folder = self.scratch / 'env'
        written = Path.write_text

        def write_text(path: Path, *args: object, **kwargs: object) -> int:
            if path.name == env.BACKUP_KEY_VAR_FILE:
                raise OSError('stopped')
            return written(path, *args, **kwargs)

        with mock.patch.object(Path, 'write_text', write_text), self.assertRaises(OSError):
            write_env(folder)
        self.assertEqual(env.replaceable_dir(str(folder)), folder)

    def test_a_folder_that_holds_anything_else_is_left_as_it_was(self):
        for number, names in enumerate((('config/', 'notes.txt'), ('config/',))):
            with self.subTest(names=names):
                folder = self.folder(*names, name=f'env-{number}')
                with self.assertRaises(SystemExit):
                    write_env(folder)
                self.assertEqual(entries(folder), sorted(name.rstrip('/') for name in names))
                self.assertEqual((folder / 'config' / 'kept.txt').read_text(), 'kept')

    @unittest.skipIf(os.geteuid() == 0, 'root removes a read-only folder')
    def test_an_env_that_cannot_be_removed_stops_the_write_with_the_cause(self):
        folder = self.folder('config/', 'backup-key-var')
        (folder / 'config').chmod(0o500)
        self.addCleanup((folder / 'config').chmod, 0o700)
        with self.assertRaises(PermissionError):
            write_env(folder)
        self.assertEqual((folder / 'config' / 'kept.txt').read_text(), 'kept')


if __name__ == '__main__':
    unittest.main()
