"""Validate the bridge and select the Settings architecture without developer tools."""
from io import BytesIO
from pathlib import Path
import struct

SETTINGS_ARCHS = ('arm64', 'arm64e')


def _architecture(subtype):
    # CPU_SUBTYPE_ARM64E carries ABI capability flags in the top byte.
    if subtype & 0x00ffffff == 2:
        return 'arm64e'
    if subtype == 0:
        return 'arm64'
    return None


def preferences_architecture(header):
    """A thin Preferences executable determines which plug-in slice it can load."""
    if len(header) != 16:
        return None
    magic, cpu, subtype, kind = struct.unpack('<4I', header)
    if (magic, cpu, kind) == (0xfeedfacf, 0x100000c, 2):
        return _architecture(subtype)
    return None


def settings_slices(data):
    """Require a universal iOS bundle with both native Settings architectures."""
    table_end = 8 + 20 * len(SETTINGS_ARCHS)
    if len(data) < table_end or struct.unpack_from('>2I', data) != (0xcafebabe, len(SETTINGS_ARCHS)):
        raise ValueError('Expected a universal arm64 and arm64e Settings bundle')
    slices = {}
    previous_end = table_end
    for index in range(len(SETTINGS_ARCHS)):
        cpu, subtype, offset, size, alignment = struct.unpack_from('>5I', data, 8 + 20 * index)
        architecture = _architecture(subtype)
        if (cpu != 0x100000c or architecture not in SETTINGS_ARCHS or architecture in slices
                or offset < previous_end or offset + size > len(data)
                or alignment > 31 or offset % (1 << alignment)):
            raise ValueError('Invalid Settings architecture table')
        binary = data[offset:offset + size]
        info = _inspect_ios(BytesIO(binary), 8, architecture)
        if info['minimum_os'] != '15.0.0':
            raise ValueError('Expected an iOS 15 Settings bundle')
        slices[architecture] = binary
        previous_end = offset + size
    return slices


def require_ios_endpoint(path, filetype=2):
    """filetype 2 is an executable (the endpoint); 8 is a bundle (the Settings page)."""
    with Path(path).open('rb') as stream:
        return _inspect_ios(stream, filetype)


def _inspect_ios(stream, filetype, architecture='arm64'):
    header = stream.read(32)
    if len(header) != 32:
        raise ValueError('The endpoint has an incomplete Mach-O header')
    magic, cpu, subtype, kind, count, length, _, _ = struct.unpack('<8I', header)
    if magic != 0xFEEDFACF or cpu != 0x100000C or kind != filetype:
        raise ValueError('The endpoint must be a thin arm64 iOS executable')
    # arm64e uses the same CPU type as arm64. Checking only cputype accepts
    # a binary that cannot run on A11 and earlier bridge devices.
    if _architecture(subtype) != architecture:
        if filetype == 8:
            raise ValueError('Settings architecture does not match its Mach-O header')
        raise ValueError('The endpoint must use generic arm64, not arm64e or a restricted CPU subtype')
    if not 0 < count <= 65536 or not 8 <= length <= 1048576:
        raise ValueError('Invalid endpoint load-command bounds')
    commands = stream.read(length)
    if len(commands) != length:
        raise ValueError('The endpoint load commands are truncated')
    offset = 0
    builds = []
    for _ in range(count):
        if offset + 8 > length:
            raise ValueError('The endpoint load command is truncated')
        command, size = struct.unpack_from('<II', commands, offset)
        if size < 8 or size % 8 or offset + size > length:
            raise ValueError('Invalid endpoint load-command size')
        if command == 0x32:  # LC_BUILD_VERSION, device iOS platform = 2.
            if size < 24:
                raise ValueError('Invalid endpoint build-version command')
            platform, minimum, _, tools = struct.unpack_from('<4I', commands, offset + 8)
            if size != 24 + tools * 8:
                raise ValueError('Invalid endpoint build-tool entries')
            builds.append((platform, minimum))
        offset += size
    if offset != length or len(builds) != 1 or builds[0][0] != 2:
        raise ValueError('The endpoint must be built for device iOS')
    version = builds[0][1]
    return {'architecture': architecture, 'platform': 'ios',
            'minimum_os': '.'.join(str(x) for x in (version >> 16, (version >> 8) & 255, version & 255))}
