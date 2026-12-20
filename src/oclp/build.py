"""Rebuild affected Modern Wireless wrappers in a copy of PatcherSupportPkg."""
import argparse
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.deployment import ARCHITECTURE, MINIMUM_MACOS, verify_macos_binary

SHIM = Path(__file__).resolve().parent / 'Shims/WiFiPeerToPeer/Main.m'
SERVICE_NAME = 'RemoteScreen'
REMOTE = '_AWDLTrafficRegistrationService' + SERVICE_NAME
FRAMEWORKS = Path('System/Library/PrivateFrameworks')
WIFI = FRAMEWORKS / 'WiFiPeerToPeer.framework/Versions/A'
IO = FRAMEWORKS / 'IO80211.framework/Versions/A'
WRAPPER = WIFI / 'WiFiPeerToPeer'
OLD = WIFI / 'WiFiPeerToPeerOld.dylib'
DAEMON = Path('usr/libexec/wifip2pd')
SYSTEM_SHIM = WIFI / 'LibSystemShim.dylib'
RESERVATION = '_OBJC_CLASS_$_WiFiP2PTrafficRegistrationReservation'
CONFIGURATION = '_OBJC_CLASS_$_AWDLTrafficRegistrationConfiguration'
TYPES = {'@': 'id', 'v': 'void', '^v': 'void *', 'I': 'unsigned int', 'q': 'long long',
         'Q': 'unsigned long long', 'd': 'double', 'c': 'char', 'C': 'unsigned char', 'B': '_Bool'}


def tool(*args):
    return subprocess.check_output(['xcrun', *args], text=True)


def check_file(path):
    if path.resolve() != path or not path.is_file() or not path.stat().st_mode & 0o111:
        raise ValueError(f'Missing, linked or non-executable input: {path}')


def exports_of(binary):
    return set(tool('nm', '-gUj', binary).splitlines())


def wireless_files(folder):
    files = [WRAPPER, OLD, IO / 'IO80211', IO / 'IO80211Old.dylib', DAEMON]
    check_file(folder / OLD)
    if (folder / SYSTEM_SHIM).exists() or str(SYSTEM_SHIM) in tool('otool', '-L', folder / OLD):
        files.append(SYSTEM_SHIM)
    return files


def discover(root):
    """Modern Wireless ships the daemon and both frameworks together."""
    targets = {}
    for folder in sorted(root.iterdir()):
        binary = folder / WRAPPER
        if not (folder / DAEMON).exists() or not binary.exists():
            continue
        check_file(binary)
        exports = exports_of(binary)
        # Legacy Wireless implements a dummy reservation in the wrapper.
        if REMOTE not in exports or RESERVATION in exports:
            continue
        if REMOTE not in implementations(binary):
            check_constant(binary)
            continue
        files = wireless_files(folder)
        for relative in files:
            path = folder / relative
            check_file(path)
            subprocess.run(['codesign', '--verify', '--strict', path], check=True)
        if tool('lipo', '-archs', binary).split() != [ARCHITECTURE]:
            raise ValueError(f'Unsupported wrapper architecture: {binary}')
        if not {RESERVATION, CONFIGURATION} <= exports_of(folder / OLD):
            raise ValueError(f'Missing wireless classes in {folder / OLD}')
        targets[folder.name] = files
    if not targets:
        raise ValueError('No affected Modern Wireless payloads found')
    return targets


def metadata(binary):
    listing = tool('otool', '-ov', binary)
    methods = re.findall(
        r'\btypes\s+\S+ \(\S+\) (\S+)\n\s*imp\s+\S+ \(\S+\) ([-+])\[(\w+)(\(Stub\))? ([\w:]+)\]',
        listing)
    # otool can mislabel a chained pointer as a bind. Read type strings from
    # dyld's resolved fixups and offsets from each exported ivar.
    fixups = tool('dyld_info', '-symbolic_fixups', binary)
    fields = re.findall(r'rebase\s+_OBJC_IVAR_\$_(\w+)\.(\w+)\n.*?rebase\s+"\2"\n.*?rebase\s+"(.)"', fixups)
    offsets = re.findall(r'offset\s+\S+ _OBJC_IVAR_\$_(\w+)\.(\w+) (\d+)', listing)
    layout = {(cls, field): int(offset) for cls, field, offset in offsets}
    exported = {name for name in exports_of(binary) if name.startswith('_OBJC_IVAR_$_')}
    declared = {f'_OBJC_IVAR_$_{cls}.{field}' for cls, field in layout}
    if (len(methods) != len(re.findall(r'^\s*imp\s+', listing, re.M))
            or len(offsets) != len(layout) or len(fields) != len(layout)
            or {(cls, field) for cls, field, _ in fields} != layout.keys() or declared != exported):
        raise ValueError(f'Unexpected Objective-C metadata: {binary}')
    ivars = [(cls, layout[cls, field], field, kind) for cls, field, kind in fields]
    return methods, sorted(ivars)


def c_type(encoding):
    if encoding not in TYPES:
        raise ValueError(f'Unsupported Objective-C type: {encoding}')
    return TYPES[encoding]


def method_stub(signature, kind, selector):
    if not re.fullmatch(r'(?:\^v|[A-Za-z@])\d+@0:8(?:(?:\^v|[A-Za-z@])\d+)*', signature):
        raise ValueError(f'Unsupported signature: {signature}')
    result, args = signature.split('@0:8')
    result_type = c_type(result.rstrip('0123456789'))
    arg_types = re.findall(r'(\^v|.)\d+', args)
    if selector.count(':') != len(arg_types):
        raise ValueError(f'Unsupported selector: {selector}')
    if arg_types:
        selector = ' '.join(f'{label}:({c_type(arg)})arg{i}'
                            for i, (label, arg) in enumerate(zip(selector.split(':'), arg_types)))
    body = 'return;' if result_type == 'void' else 'return 0;'
    return f'{kind} ({result_type}){selector} {{ {body} }}'


def wrapper_source(methods, ivars, exports):
    # The released package contains the compiled wrapper, without its Stubber
    # build inputs. Regenerate only the reviewed zero-return declarations.
    fields = defaultdict(list)
    for cls, _, name, kind in ivars:
        fields[cls].append(f'    {c_type(kind)} {name};')
    groups = defaultdict(list)
    for signature, kind, cls, category, selector in methods:
        groups[cls, category].append(method_stub(signature, kind, selector))
    lines = ['#import "Main.m"']
    for (cls, category), stubs in groups.items():
        lines.append(f'@interface {cls} : NSObject')
        if fields[cls]:
            lines.extend(['{', *fields[cls], '}'])
        if category:
            lines.extend(['@end', f'@interface {cls} {category}'])
        lines.extend(['@end', f'@implementation {cls} {category}', *stubs, '@end'])
    for symbol in sorted(exports - {REMOTE}):
        if re.fullmatch(r'_AWDLTrafficRegistrationService\w+', symbol):
            lines.append(f'unsigned long {symbol[1:]}(void) {{ return 0; }}')
    return '\n'.join(lines) + '\n'


def implementations(binary):
    """Compare machine instructions by function, ignoring alignment padding."""
    listing = tool('llvm-objdump', '--macho', '--disassemble', binary)
    bodies = {}
    label = None
    for line in listing.splitlines()[2:]:
        if line.endswith(':'):
            label = line[:-1]
            if label in bodies:
                raise ValueError(f'Duplicate implementation in {binary}: {label}')
            bodies[label] = bytearray()
        else:
            if label is None or line.count('\t') < 2:
                raise ValueError(f'Unsupported disassembly in {binary}')
            _, data, op, *_ = line.split('\t')
            if not op.startswith('nop'):
                bodies[label].extend(bytes.fromhex(data))
    return bodies


def imports(binary):
    return set(re.findall(r'0x\w+\s+(\S+)\s+\(from ([^)]+)\)', tool('dyld_info', '-imports', binary)))


def linkage(binary):
    links = [line.strip() for line in tool('otool', '-L', binary).splitlines()[1:]]
    identity = re.fullmatch(re.escape('/' + str(WRAPPER)) +
                            r' \(compatibility version ([\d.]+), current version ([\d.]+)\)', links[0] if links else '')
    reexports = [line for line in links if 'reexport' in line]
    if not identity or len(reexports) != 1 or not reexports[0].startswith('/' + str(OLD) + ' '):
        raise ValueError(f'Unexpected WiFiPeerToPeer linkage: {binary}')
    return identity[1], identity[2], reexports[0]


def check_linkage(binary, result):
    if linkage(result) != linkage(binary):
        raise ValueError(f'Install name or re-export changed: {binary}')
    if imports(result) != imports(binary) | {('___CFConstantStringClassReference', 'CoreFoundation')}:
        raise ValueError(f'Unexpected imports: {binary}')
    check_constant(result)


def check_constant(result):
    # Follow the exported pointer to its specific CFString. Symbolic fixups
    # can group adjacent globals under a single label.
    exports = tool('dyld_info', '-exports', result)
    addresses = re.findall(r'^\s*(0x[\da-fA-F]+)\s+' + re.escape(REMOTE) + r'\s*$', exports, re.M)
    if len(addresses) != 1:
        raise ValueError(f'{result}: expected one RemoteScreen export')
    address = int(addresses[0], 16)
    fixups = tool('dyld_info', '-fixups', result)
    rebases = re.findall(r'\b(0x[\da-fA-F]+)\s+rebase\s+(0x[\da-fA-F]+)\s*$', fixups, re.M)
    targets = [int(target, 16) for source, target in rebases if int(source, 16) == address]
    if len(targets) != 1:
        raise ValueError(f'{result}: invalid RemoteScreen pointer')
    bindings = re.findall(r'^\s*(\w+)\s+__cfstring\s+(0x[\da-fA-F]+)\s+bind\s+'
                          r'\S+/___CFConstantStringClassReference\s*$', fixups, re.M)
    segments = [segment for segment, location in bindings if int(location, 16) == targets[0]]
    if len(segments) != 1:
        raise ValueError(f'{result}: expected a RemoteScreen CFString')
    strings = tool('dyld_info', '-section', segments[0], '__cfstring', result)
    entries = re.findall(r'^\s*(0x[\da-fA-F]+)\s+class:\s+\S+\s+flags:\s+\S+\s+'
                         r'string: "([^"\n]*)"\s+length: (\d+)\s*$', strings, re.M)
    values = [(value, int(size)) for location, value, size in entries if int(location, 16) == targets[0]]
    if values != [(SERVICE_NAME, len(SERVICE_NAME))]:
        raise ValueError(f'{result}: invalid RemoteScreen constant')


def rebuild(root, version, scratch):
    binary = root / version / WRAPPER
    methods, fields = metadata(binary)
    exports = exports_of(binary)
    expected = implementations(binary)
    # Compare to a local compiler-generated zero stub instead of pinning
    # instructions from a particular release of Stubber.
    flags = ['-arch', ARCHITECTURE, f'-mmacosx-version-min={MINIMUM_MACOS}']
    control = scratch / 'control.c'
    control.write_text('unsigned long stub(void) { return 0; }\n')
    obj = scratch / 'control.o'
    tool('clang', *flags, '-c', control, '-o', obj)
    if not expected.get(REMOTE) or expected.pop(REMOTE) != implementations(obj).get('_stub'):
        raise ValueError(f'Unexpected RemoteScreen implementation in {binary}')
    compatibility, current, _ = linkage(binary)
    source = scratch / 'wrapper.m'
    source.write_text(wrapper_source(methods, fields, exports))
    result = scratch / 'WiFiPeerToPeer'
    tool('clang', *flags, '-dynamiclib',
         '-Wl,-not_for_dyld_shared_cache',
         '-Werror', '-Wno-objc-missing-super-calls', '-I', SHIM.parent, source,
         '-install_name', '/' + str(WRAPPER), '-current_version', current, '-compatibility_version', compatibility,
         '-Xlinker', '-reexport_library', '-Xlinker', root / version / OLD,
         '-framework', 'CoreFoundation', '-lobjc', '-o', result)
    subprocess.run(['codesign', '--sign', '-', result], check=True)
    subprocess.run(['codesign', '--verify', '--strict', result], check=True)
    verify_macos_binary(result)
    rebuilt_methods, rebuilt_fields = metadata(result)
    if sorted(rebuilt_methods) != sorted(methods) or rebuilt_fields != fields:
        raise ValueError(f'{version}: Objective-C metadata changed')
    if exports_of(result) != exports:
        raise ValueError(f'{version}: wrapper ABI changed')
    if implementations(result) != expected:
        raise ValueError(f'{version}: unrelated implementation changed')
    check_linkage(binary, result)
    result.chmod(binary.stat().st_mode & 0o777)
    result.replace(binary)
    digest = sha256(binary.read_bytes()).hexdigest()
    print(f'{version}: {len(methods)} methods, {len(fields)} ivars, {len(exports)} exports, {digest}')


def build(source, destination):
    source = source.resolve(strict=True)
    destination = destination.absolute()
    inside_source = any(p.exists() and p.samefile(source) for p in destination.resolve().parents)
    if destination.exists() or destination.is_symlink() or inside_source:
        raise ValueError('Choose a new output directory outside the input tree')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        scratch = Path(temp).resolve()
        staged = scratch / 'Universal-Binaries'
        shutil.copytree(source, staged, symlinks=True)
        for version in discover(staged):
            rebuild(staged, version, scratch)
        staged.rename(destination)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='Original Universal-Binaries directory')
    parser.add_argument('destination', type=Path, help='New Universal-Binaries directory')
    args = parser.parse_args()
    try:
        build(args.source, args.destination)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
