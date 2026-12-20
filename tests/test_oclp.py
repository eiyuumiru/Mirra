"""Exercise payload discovery and ABI checks with locally built frameworks."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.oclp import build


@unittest.skipUnless(sys.platform == 'darwin', 'requires macOS Mach-O tools')
class WirelessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / 'input'
        self.output = self.root / 'output'
        self.folder = self.source / 'vendor release'
        self.compile(build.OLD, ROOT / 'tests/awdl-fixture.m', '-DAWDL_CLASSES_ONLY',
                     '-fobjc-arc', '-framework', 'Foundation')
        for path in (build.IO / 'IO80211', build.IO / 'IO80211Old.dylib', build.DAEMON):
            target = self.folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(self.folder / build.OLD, target)

    def compile(self, relative, source, *flags):
        target = self.folder / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        build.tool('clang', '-arch', build.ARCHITECTURE, '-dynamiclib',
                   f'-mmacosx-version-min={build.MINIMUM_MACOS}', '-install_name', '/' + str(relative),
                   '-current_version', '3.2', '-compatibility_version', '2',
                   '-Wl,-not_for_dyld_shared_cache', source, *flags, '-o', target)
        subprocess.run(['codesign', '--sign', '-', target], check=True)

    def wrapper(self, value):
        source = self.root / 'fixture.m'
        source.write_text(f"""#import <Foundation/Foundation.h>
@interface WirelessFixture : NSObject {{ unsigned int counter; }}
@end
@implementation WirelessFixture
- (unsigned int)count {{ return 0; }}
@end
unsigned long AWDLTrafficRegistrationServiceRemoteScreen(void) {{ return {value}; }}
""")
        self.compile(build.WRAPPER, source, '-Xlinker', '-reexport_library',
                     '-Xlinker', self.folder / build.OLD, '-lobjc')

    def test_single_unnumbered_payload_and_different_layout(self):
        self.wrapper(0)
        original = self.folder / build.WRAPPER
        before = original.read_bytes()
        build.build(self.source, self.output)
        fixed = self.output / self.folder.name / build.WRAPPER
        self.assertEqual(original.read_bytes(), before)
        self.assertEqual(build.metadata(original), build.metadata(fixed))
        self.assertEqual(build.linkage(original), build.linkage(fixed))
        build.check_constant(fixed)
        with self.assertRaisesRegex(ValueError, 'No affected'):
            build.discover(self.output)

    def test_real_implementation_stops_publication(self):
        self.wrapper(1)
        with self.assertRaisesRegex(ValueError, 'Unexpected RemoteScreen'):
            build.build(self.source, self.output)
        self.assertFalse(self.output.exists())

    def constant_wrapper(self, definitions, *flags):
        source = self.root / 'constants.m'
        source.write_text('#import <Foundation/Foundation.h>\n' + ''.join(
            f'NSString *const {name} = @"{value}";\n' for name, value in definitions))
        self.compile(build.WRAPPER, source, '-framework', 'Foundation', *flags)

    def test_correct_export_after_an_unrelated_string(self):
        for flags in ((), ('-Wl,-no_data_const',)):
            with self.subTest(flags=flags):
                self.constant_wrapper([('Other', 'Unrelated'), (build.REMOTE[1:], 'RemoteScreen')], *flags)
                build.check_constant(self.folder / build.WRAPPER)
                with self.assertRaisesRegex(ValueError, 'No affected'):
                    build.discover(self.source)

    def test_unrelated_string_cannot_validate_the_wrong_export_in_a_mixed_payload(self):
        self.wrapper(0)
        shutil.copytree(self.folder, self.source / 'affected')
        self.constant_wrapper([(build.REMOTE[1:], 'WrongService'), ('Decoy', 'RemoteScreen')])
        with self.assertRaisesRegex(ValueError, 'invalid RemoteScreen constant'):
            build.build(self.source, self.output)
        self.assertFalse(self.output.exists())
