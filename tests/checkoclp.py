"""Check a local payload against a clean build, then exercise the actual re-export."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.oclp import build

# Only the disposable test consumer uses this library search path. Restrict
# it to the verified framework files. The test stops before enabling traffic.
PROFILE = """(version 1)
(allow default)
(deny network*)
(deny file-write*)
(deny mach-lookup (global-name "com.apple.wifip2pd") (global-name "com.apple.wifid"))
"""


def check(source, payload, scratch):
    targets = build.discover(source)
    original = scratch / 'original'
    for version, files in targets.items():
        for relative in files:
            target = original / version / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / version / relative, target)
    reference = scratch / 'reference'
    build.build(original, reference)

    probe = scratch / 'consumer'
    subprocess.run(['xcrun', 'clang', '-arch', build.ARCHITECTURE, '-Wall', '-Wextra', '-Werror',
                    '-fobjc-arc', '-framework', 'Foundation', ROOT / 'tests/oclp-payload.m',
                    '-o', probe], check=True)
    for version, files in targets.items():
        folder = scratch / 'consumers' / version
        folder.mkdir(parents=True)
        for relative in files:
            path = payload / version / relative
            expected = reference / version / relative
            build.check_file(path)
            if relative.parent == build.WIFI:
                path = shutil.copy2(path, folder / relative.name)
            if path.read_bytes() != expected.read_bytes():
                raise ValueError(f'{version}: unexpected content in {relative}')
        for image in folder.iterdir():
            subprocess.run(['codesign', '--verify', '--strict', image], check=True)
        print(f'Testing {version}', flush=True)
        subprocess.run(['sandbox-exec', '-p', PROFILE, '/usr/bin/env', f'DYLD_LIBRARY_PATH={folder}',
                        probe, folder / build.WRAPPER.name], check=True, timeout=30)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='Original Universal-Binaries directory')
    parser.add_argument('payload', type=Path, help='Rebuilt Universal-Binaries directory')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        check(args.source.resolve(), args.payload.resolve(), Path(temp).resolve())
