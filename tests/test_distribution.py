import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import subprocess
import unittest
from unittest.mock import patch
import zipfile
import struct
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from distribution import ARCHIVE_ROOT, FILE_LIST, export_source, source_payload


class RepositorySourceExportTests(unittest.TestCase):
    def test_protocol_check_explains_missing_tls_before_starting_endpoint(self):
        from bridgeclient import BridgeError
        script = Path(__file__).with_name('checkendpoint.py')
        unavailable = BridgeError('TLS unavailable', 'bridge_tls_unavailable')
        with patch('bridgeclient.tls_context', side_effect=unavailable), patch.object(sys, 'argv', [str(script)]), \
                patch.object(sys, 'stderr', new_callable=io.StringIO) as errors, self.assertRaises(SystemExit) as exit_info:
            runpy.run_path(str(script), run_name='__main__')
        self.assertEqual(exit_info.exception.code, 2)
        for hint in ('make app', 'PYTHON', 'TLS-PSK'):
            self.assertIn(hint, errors.getvalue())

    def test_export_contains_every_rust_module_and_manifest(self):
        repository = Path(__file__).resolve().parents[1]
        _, manifest = source_payload(repository)
        expected = {str(path.relative_to(repository))
                    for pattern in ('crates/**/*.rs', 'crates/**/Cargo.toml')
                    for path in (repository / 'rust').glob(pattern)}
        expected.update(('rust/Cargo.toml', 'rust/Cargo.lock'))
        self.assertFalse(expected - manifest['files'].keys())

    def test_export_includes_wire_boundary_regressions(self):
        data, _ = source_payload(Path(__file__).resolve().parents[1])
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertIn(ARCHIVE_ROOT + '/tests/test_wire.py', archive.namelist())

    def test_export_can_resolve_the_documented_endpoint_protocol_target(self):
        repository = Path(__file__).resolve().parents[1]
        data, _ = source_payload(repository)
        with tempfile.TemporaryDirectory() as directory:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                archive.extractall(directory)
            exported = Path(directory) / ARCHIVE_ROOT
            self.assertTrue((exported / 'tests/checkendpoint.py').is_file())
            result = subprocess.run(['make', '-n', 'endpoint-protocol'], cwd=exported,
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class SourceExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'config').mkdir()
        (self.root / 'README.md').write_text('Example source\n')
        self.files = ['README.md', FILE_LIST]
        self.declare()

    def declare(self):
        (self.root / FILE_LIST).write_text(json.dumps({'schema_version': 1, 'files': self.files}))

    def test_unlisted_secrets_and_generated_artifacts_are_excluded(self):
        for name in ('private/key', 'runtime/session.json', 'config/local.json',
                     'docs/active.json', 'src/debug-not-for-sharing.py', 'build/app'):
            path = self.root / name; path.parent.mkdir(exist_ok=True)
            path.write_text('DO-NOT-EXPORT')
        data, manifest = source_payload(self.root)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(set(archive.namelist()), {
                ARCHIVE_ROOT + '/' + name for name in [*self.files, 'manifest.json']})
            self.assertFalse(any(b'DO-NOT-EXPORT' in archive.read(name) for name in archive.namelist()))
        self.assertEqual(set(manifest['files']), set(self.files))

    def test_source_timestamps_and_permissions_do_not_change_archive(self):
        first, _ = source_payload(self.root)
        os.utime(self.root / 'README.md', (1, 1))
        (self.root / 'README.md').chmod(0o600)
        second, _ = source_payload(self.root)
        self.assertEqual(first, second)
        export = export_source(self.root)
        self.assertFalse(export['already_present'])
        self.assertTrue(export_source(self.root)['already_present'])

    def test_path_policy_refuses_private_and_escaping_paths_even_if_listed(self):
        for name in ('docs/active.json', 'config/local.json', 'private/key.py',
                     '../README.md', '/tmp/source.py', 'src/../README.md',
                     'scripts//tool.py', 'scripts/.device-access/key.py', 'build/helper.m'):
            with self.subTest(name=name):
                self.files = ['README.md', FILE_LIST, name]; self.declare()
                with self.assertRaises(ValueError):
                    source_payload(self.root)

    def test_symlink_file_and_parent_are_not_followed(self):
        (self.root / 'scripts').mkdir()
        (self.root / 'scripts/tool.py').symlink_to(self.root / 'README.md')
        self.files.append('scripts/tool.py'); self.declare()
        with self.assertRaises(OSError):
            source_payload(self.root)
        (self.root / 'scripts/tool.py').unlink()
        (self.root / 'scripts').rmdir()
        (self.root / 'scripts').symlink_to(self.root / 'config', target_is_directory=True)
        with self.assertRaises(OSError):
            source_payload(self.root)

    def test_binary_and_private_key_content_in_listed_file_are_refused(self):
        for data in (b'MachO\0binary', b'-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n'):
            with self.subTest(data=data):
                (self.root / 'README.md').write_bytes(data)
                with self.assertRaises(ValueError):
                    source_payload(self.root)

    def test_screenshots_are_pixels_only_and_keep_source_path_safety(self):
        def chunk(kind, data):
            return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff)
        header = chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 6, 0, 0, 0))
        pixels = chunk(b'IDAT', zlib.compress(b'\0\xff\xff\xff\xff'))
        ending = chunk(b'IEND', b'')
        png = b'\x89PNG\r\n\x1a\n' + header + pixels + ending
        path = self.root / 'docs/images/app.png'; path.parent.mkdir(parents=True)
        self.files.append('docs/images/app.png'); self.declare(); path.write_bytes(png)
        data, _ = source_payload(self.root)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.read(ARCHIVE_ROOT + '/docs/images/app.png'), png)
        for corrupt in (png + b'PRIVATE', png[:-5],
                        b'\x89PNG\r\n\x1a\n' + header + chunk(b'tEXt', b'PRIVATE') + pixels + ending):
            with self.subTest(corrupt=corrupt):
                path.write_bytes(corrupt)
                with self.assertRaises(ValueError):
                    source_payload(self.root)
        for name in ('src/app.png', '.github/.private/key.py', '.github/../private/key.py'):
            self.files = ['README.md', FILE_LIST, name]; self.declare()
            with self.assertRaises(ValueError):
                source_payload(self.root)

    def test_duplicate_or_missing_source_and_existing_output_fail_safely(self):
        self.files.append('README.md'); self.declare()
        with self.assertRaises(ValueError):
            source_payload(self.root)
        self.files[-1] = 'scripts/absent.py'; self.declare()
        with self.assertRaises(OSError):
            source_payload(self.root)
        self.files.pop(); self.declare()
        output = self.root / 'review.zip'; output.write_bytes(b'preserve-existing')
        with self.assertRaises(FileExistsError):
            export_source(self.root, output)
        self.assertEqual(output.read_bytes(), b'preserve-existing')
