import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from deployment import ARCHITECTURE, build_rust, compiler_flags, rust_environment, verify_macos_binary, verify_app


class RustBuildTests(unittest.TestCase):
    def test_remapping_preserves_flags_and_paths_with_spaces(self):
        root = Path('/source checkout')
        for supplied, expected in [({'RUSTFLAGS': '-C opt-level=s'}, ['-C', 'opt-level=s']),
                                   ({'CARGO_ENCODED_RUSTFLAGS': '-L\x1f/path with spaces'}, ['-L', '/path with spaces'])]:
            with self.subTest(supplied=supplied), patch.dict(os.environ, supplied, clear=True):
                env = rust_environment('sdk', 'target', root / 'target', {root: '.'})
                self.assertEqual(env['CARGO_ENCODED_RUSTFLAGS'].split('\x1f'),
                                 [*expected, '--remap-path-prefix=/source checkout=.'])

    def test_stale_workspace_or_dependency_paths_block_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            workspace = root / 'source'
            cache = root / 'custom cache'
            built = workspace / 'target' / (ARCHITECTURE + '-apple-darwin') / 'release/mirra-cli'
            built.parent.mkdir(parents=True)
            output = root / 'published'
            output.write_bytes(b'previous')
            with patch.dict(os.environ, CARGO_HOME=str(cache)), patch('deployment.subprocess.run'), \
                    patch('deployment.verify_macos_binary'):
                for path in (workspace / 'target', cache / 'registry'):
                    built.write_bytes(os.fsencode(path / 'private'))
                    with self.assertRaisesRegex(ValueError, 'local Rust'):
                        build_rust(workspace / 'Cargo.toml', output, sdk='test')
                    self.assertEqual(output.read_bytes(), b'previous')


@unittest.skipUnless(sys.platform == 'darwin' and shutil.which('xcrun'), 'Requires the macOS linker')
class DeploymentTargetTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / 'main.c'
        self.source.write_text('int main(void) { return 0; }\n')

    def build(self, name, flags):
        binary = self.root / name
        subprocess.run(['xcrun', 'clang', *flags, str(self.source), '-o', str(binary)],
                       capture_output=True, check=True, timeout=30)
        return binary

    def test_shared_flags_produce_a_real_sequoia_executable(self):
        binary = self.build('sequoia', compiler_flags())
        self.assertEqual(verify_macos_binary(binary),
                         {'architecture': 'x86_64', 'minimum_macos': '15.0'})

    def test_openssl_defines_cannot_embed_build_directories(self):
        self.source.write_text('#include <stdio.h>\nint main(void) { puts(ENGINESDIR); puts(MODULESDIR); }\n')
        with patch.dict(os.environ, CFLAGS_test_target='-Werror'):
            env = rust_environment('sdk', 'test-target', self.root, {})
        flags = shlex.split(env['CFLAGS_test_target'])
        self.assertIn('-Werror', flags)
        binary = self.build('paths', [*flags, f'-DENGINESDIR="{self.root}/engines"',
                                      f'-DMODULESDIR="{self.root}/modules"'])
        self.assertEqual(subprocess.check_output([binary], text=True).splitlines(), [os.devnull, os.devnull])

    def test_newer_binary_cannot_be_packaged_as_sequoia(self):
        binary = self.build('newer', ['-target', 'x86_64-apple-macos26.0'])
        with self.assertRaisesRegex(ValueError, 'requires macOS 26.0'):
            verify_macos_binary(binary)

    def test_old_runtime_is_allowed_and_wrong_architecture_is_rejected(self):
        older = self.build('older', ['-target', 'x86_64-apple-macos10.15'])
        self.assertEqual(verify_macos_binary(older)['minimum_macos'], '10.15')
        arm = self.build('arm', ['-target', 'arm64-apple-macos15.0'])
        with self.assertRaisesRegex(ValueError, 'Missing x86_64'):
            verify_macos_binary(arm)

    def test_app_metadata_cannot_disagree_with_its_target(self):
        contents = self.root / 'Mirra.app/Contents'
        contents.mkdir(parents=True)
        (contents / 'Info.plist').write_bytes(plistlib.dumps({'LSMinimumSystemVersion': '26.0'}))
        with self.assertRaisesRegex(ValueError, 'minimum macOS differs'):
            verify_app(contents.parent)


if __name__ == '__main__':
    unittest.main()
