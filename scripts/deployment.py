"""Shared macOS build target and verification of every shipped native binary."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess

MINIMUM_MACOS = '15.0'
ARCHITECTURE = 'x86_64'
MAGICS = {b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xca\xfe\xba\xbe',
          b'\xbe\xba\xfe\xca', b'\xca\xfe\xba\xbf', b'\xbf\xba\xfe\xca'}


def compiler_flags(sdk=None):
    sdk = sdk or os.environ.get('MIRRA_MACOS_SDK') or subprocess.check_output(
        ['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip()
    return ['-target', f'{ARCHITECTURE}-apple-macos{MINIMUM_MACOS}', '-isysroot', sdk,
            '-Werror=unguarded-availability-new']


def swift_flags(sdk=None):
    _, target, _, sdk, _ = compiler_flags(sdk)
    return ['-target', target, '-sdk', sdk]


def build_rust(manifest, output, sdk=None):
    """Build the mirra-cli binary of the Rust workspace at `manifest` and copy it to `output`."""
    _, _, _, sdk, _ = compiler_flags(sdk)
    manifest = Path(manifest).resolve()
    target_dir = manifest.parent / 'target'
    triple = ARCHITECTURE + '-apple-darwin'
    env = {**os.environ, 'SDKROOT': sdk, 'MACOSX_DEPLOYMENT_TARGET': MINIMUM_MACOS, 'CARGO_TARGET_DIR': str(target_dir)}
    # Cargo runs inside the Python recipe without make's jobserver descriptors.
    for name in ('MAKEFLAGS', 'MFLAGS', 'CARGO_MAKEFLAGS'):
        env.pop(name, None)
    subprocess.run(['cargo', 'build', '--release', '--locked', '--manifest-path', str(manifest),
                    '-p', 'mirra-cli', '--target', triple], env=env, check=True)
    built = target_dir / triple / 'release' / 'mirra-cli'
    verify_macos_binary(built)
    shutil.copyfile(built, output)
    os.chmod(output, 0o755)


def version(value):
    return tuple(int(part) for part in value.split('.')) + (0,) * (3 - len(value.split('.')))


def verify_macos_binary(path):
    architectures = subprocess.check_output(['xcrun', 'lipo', '-archs', str(path)], text=True).split()
    if ARCHITECTURE not in architectures:
        raise ValueError(f'Missing {ARCHITECTURE} slice: {path}')
    output = subprocess.check_output(
        ['xcrun', 'vtool', '-arch', ARCHITECTURE, '-show-build', str(path)], text=True)
    modern = re.findall(r'platform\s+(\w+)\s+minos\s+([\d.]+)', output)
    legacy = re.findall(r'cmd LC_VERSION_MIN_MACOSX\s+cmdsize \d+\s+version ([\d.]+)', output)
    records = modern + [('MACOS', item) for item in legacy]
    if len(records) != 1 or records[0][0] != 'MACOS':
        raise ValueError(f'Expected one macOS deployment target: {path}')
    minimum = records[0][1]
    if version(minimum) > version(MINIMUM_MACOS):
        raise ValueError(f'{path} requires macOS {minimum}; the app promises {MINIMUM_MACOS}')
    return {'architecture': ARCHITECTURE, 'minimum_macos': minimum}


def verify_app(app):
    import plistlib
    from macho import require_ios_endpoint, settings_slices
    app = Path(app)
    info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    if info.get('LSMinimumSystemVersion') != MINIMUM_MACOS:
        raise ValueError('App minimum macOS differs from the compiled target')
    endpoint = app / 'Contents/Resources/Support/build/endpoint'
    require_ios_endpoint(endpoint)
    settings = app / 'Contents/Resources/Support/build/settings'
    settings_slices(settings.read_bytes())
    binaries = {}
    for path in sorted(app.rglob('*')):
        if not path.is_file() or path in (endpoint, settings):
            continue
        with path.open('rb') as stream:
            magic = stream.read(4)
        if magic in MAGICS:
            binaries[str(path.relative_to(app))] = verify_macos_binary(path)
    required = {'Contents/MacOS/Mirra', 'Contents/MacOS/password',
                'Contents/Resources/Support/build/mirra-cli',
                'Contents/Resources/Support/python/bin/python3'}
    if not required.issubset(binaries):
        raise ValueError('App is missing a required native executable')
    return {'minimum_macos': MINIMUM_MACOS, 'architecture': ARCHITECTURE,
            'binaries': binaries, 'ios_endpoint_checked': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk')
    parser.add_argument('--flags', action='store_true')
    parser.add_argument('--swift-flags', action='store_true')
    parser.add_argument('--build-rust', nargs=2, metavar=('MANIFEST', 'OUTPUT'))
    parser.add_argument('--stamp', type=Path)
    parser.add_argument('--app', type=Path)
    args = parser.parse_args()
    if args.app:
        print(json.dumps(verify_app(args.app), indent=2))
    elif args.stamp:
        contents = json.dumps(compiler_flags(args.sdk)) + '\n'
        if not args.stamp.exists() or args.stamp.read_text() != contents:
            args.stamp.write_text(contents)
    elif args.flags:
        print(shlex.join(compiler_flags(args.sdk)))
    elif args.swift_flags:
        print(shlex.join(swift_flags(args.sdk)))
    elif args.build_rust:
        build_rust(*args.build_rust, sdk=args.sdk)
    else:
        parser.error('Choose --flags, --stamp or --app')


if __name__ == '__main__':
    main()
