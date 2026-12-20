# Media transport

The `awdl-single-tile` profile adapts Apple's media transport for the supported
host. Bridge selection is configured separately. Native authentication,
encryption, lock-state checks and response callbacks are preserved.

## Profile behavior

| Area | Behavior |
| --- | --- |
| UDP parameters | Include peer-to-peer traffic, permit local address reuse and require AWDL |
| IPv6 endpoints | Fill missing link-local scope and use the local AWDL address while preserving the source port |
| Listener handoff | Release the matching UDP reservation before media reuses its port |
| Stream start | Translate media type 3 to socket type 1, remote traffic flags to `0x10000` and stream flags to Handoff (`4`) |
| Local traffic flags | Translate exactly `0x10000` to zero |
| Local stream flags | Translate exactly `6` to zero for ordinary AWDL |
| Video tiles | Offer one tile when the native offer contains more than one |
| Other fields | Preserve native bitrate, codec, dimensions, FEC and unrelated values |

The adapter returns the actual Network.framework result. Video uses Apple's
renderer and the host's VideoToolbox decoder. See [Decoder compatibility](Decoder.md)
for the optional decoder route.

Wi-Fi conditions and decoder behavior affect motion and display quality.
Inspect packet loss, stream dimensions and decoder errors before changing
transport settings. Router channels and driver installation are external to Mirra.

## OCLP RemoteScreen service repair

[Issue #3](https://github.com/eiyuumiru/Mirra/issues/3) reports a crash in
`WiFiP2PTrafficRegistrationReservation initForService:` on an OCLP host after
bridge setup succeeds. The OCLP WiFiPeerToPeer wrapper exports the
`_AWDLTrafficRegistrationServiceRemoteScreen` constant as an x86 function stub.
Apple code reads its instruction bytes as an NSString pointer and crashes when
copying that invalid object. The initial T2 explanation in the issue was
[corrected by its author](https://github.com/eiyuumiru/Mirra/issues/3#issuecomment-6746456521).

`awdl-service.m` isolates the repair co-authored with
[@OiviaDesu](https://github.com/OiviaDesu), adapted from his
[PR #4](https://github.com/eiyuumiru/Mirra/pull/4). After media profile
validation, it requires the exact eight stub bytes inside a loaded x86_64
`__TEXT,__text` section and the expected Objective-C initializer signature.
Only the invalid stub-derived argument becomes the string `RemoteScreen`.
Stock constants, unknown stubs and other service values are left alone. The
replacement preserves initializer ownership and does not retain the invalid
argument. An inherited method is overridden only on the target class.

The lookup uses the public C spelling
`AWDLTrafficRegistrationServiceRemoteScreen` with `dlsym`. The earlier lookup
included the Mach-O underscore prefix and could return no symbol, preventing
the repair in the 0.1.1 package. @OiviaDesu corrected the lookup in
[PR #5](https://github.com/eiyuumiru/Mirra/pull/5).

The [contributor's successful correction retest](https://github.com/eiyuumiru/Mirra/issues/3#issuecomment-6787375682)
applies to MacBookPro10,1, OCLP 3.0.0-rc.5 and build `25G332`, with the `no_fls`
decoder route and an iPhone8,2 bridge on `19H422`. It does not establish that an
iMac startup failure has the same cause. Automatic selection checks the live AVConference import.
See [Decoder compatibility](Decoder.md) for unload failure and fallback behavior.

### Building the OCLP wrapper for issue #9

The WiFiPeerToPeer wrappers in the [13.7.2-24 and 13.7.2-25 payloads](https://github.com/dortania/PatcherSupportPkg/tree/2.0.10/Universal-Binaries)
export the same function stub. For [issue #9](https://github.com/eiyuumiru/Mirra/issues/9),
the [wrapper source](../src/oclp/Shims/WiFiPeerToPeer/Main.m) defines the service
as an `NSString *const` containing `RemoteScreen`. This change takes effect when
the wireless payload is rebuilt and deployed through OCLP.

Use a trusted, clean checkout of PatcherSupportPkg. The example uses
[2.0.10](https://github.com/dortania/PatcherSupportPkg/tree/694592c8eb8c9a41679debd84ceeaefd948c8d6b)
as a sibling of Mirra. From Mirra on Intel macOS with Xcode tools,
choose a new output directory and run both commands with the same toolchain.

```sh
python3 src/oclp/build.py ../PatcherSupportPkg/Universal-Binaries build/oclp/Universal-Binaries
python3 tests/checkoclp.py ../PatcherSupportPkg/Universal-Binaries build/oclp/Universal-Binaries
```

The builder looks for the daemon and frameworks shipped together by
[Modern Wireless](https://github.com/dortania/OpenCore-Legacy-Patcher/blob/24e489515bb67e24e31e916705de12158afdce92/opencore_legacy_patcher/sys_patch/patchsets/hardware/networking/modern_wireless.py#L96-L115).
It selects function stubs where the original library owns both the reservation
and configuration classes. Legacy wrappers that define the reservation themselves
and wrappers already exporting the string are skipped. A single complete
affected variant is sufficient.

For each selected variant the builder verifies signatures, compares RemoteScreen
with a locally compiled zero stub and derives the exports, methods, ivars and
library versions from the wrapper. It builds for Mirra's shared Intel deployment
target and signs the result ad hoc. Changes to unrelated instructions, method
encodings, field layouts, imports, exports or re-exports abort the entire copy.
A different compiler may emit different instructions and fail this check.
Use the default linker settings. With classic fixups (`-no_fixup_chains`),
the builder can reject valid imports or a valid `RemoteScreen` string after
another constant. If validation fails, the builder discards the staged copy.

The offline test compares each selected wireless set with a fresh build.
It loads each wrapper and its original libraries in a sandboxed consumer,
checks the class owners and round-trips both RemoteScreen and AirPlay through
the reservation and secure coding APIs. It stops before enabling traffic.
Testing the system loader, live Wi-Fi and Mirroring requires a patched Mac.

When using the original [Moraea Stubber](https://github.com/moraea/moraea-common/blob/1d57d082f55bf5fdab8736b4eb48a08aad58a51f/Tools/Stubber.m#L380-L407)
build inputs, merge the shim into `Shims/WiFiPeerToPeer/Main.m`. Keep
the literal `// nostub` line in the scanned directory so Stubber skips the
function.

`make awdl-service` links the shim to a fixture for the old library. It tests
reservation and identifier decoding before calling Mirra's repair and checks
that the repair skips both initializers.

## AWDL reservation type errors

[Issue #10](https://github.com/eiyuumiru/Mirra/issues/10) reports an `NSDate`
where `wifip2pd` requires an `NSString` for
`AWDLTrafficRegistrationConfiguration.uniqueIdentifierKey`. In the
[Sequoia wireless payload](https://github.com/dortania/PatcherSupportPkg/tree/1.9.7/Universal-Binaries/13.7.2-24/System/Library/PrivateFrameworks/WiFiPeerToPeer.framework/Versions/A),
the reservation uses its service as the configuration identifier. On Intel,
the stub bytes can resemble a tagged object that survives a copy. The
reporter's installed framework and the original identifier are unconfirmed.

Mirra checks the framework's own exports when the global lookup misses. This
covers local loading and resolves the service before the first reservation.
When the known stub and reservation ABI match, Mirra also checks
`initWithUniqueIdentifier:peerAddress:` in the same image. This second check
requires the exact method signature and replaces only the same eight-byte
value. Genuine dates and peer addresses pass through unchanged.

For a failed connection, compare these entries from the same attempt.

| Log entry | Meaning |
| --- | --- |
| Library Validation rejected a Mirra library | Check [host compatibility](Installation.md#macos-blocked-mirroring-support) first. |
| `oclp_remote_screen_service_repaired=1` | The reservation repair was installed. |
| `oclp_remote_screen_replaced=reservation` or `=configuration` | That initializer received the exact bad value and substituted the string. |
| `wifip2pd` still reports an `NSDate` | Include the event order, Mirra version, OS build and Wi-Fi patch version when reporting. This message alone cannot identify the sender. |

`make awdl-service` checks the public class and exported-symbol lookup with local
fixture classes, including stock paths, mismatched code and ABI, repeated
installation, inherited methods, argument preservation and object lifetime.
Separate processes exercise a locally loaded framework and a framework first
loaded by the repair. Both round-trip the identifier through an NSString-only
secure decoder. A live connection still requires testing on the affected Mac.

## Resolution and text clarity

The incoming video resolution and the pixels used to display the Mirroring
window are separate measurements. A full-resolution stream can still look soft
when the entire phone screen is reduced to a small window. Window dimensions
are measured in points; the display's backing scale determines their pixel size.
Check the video area itself, excluding the window frame.

Apple's **View > Larger** option can improve readability, but the window presets
do not guarantee one display pixel for each source pixel. A display with more
physical pixels and an appropriate HiDPI mode can retain more detail. Zooming
content or increasing its text size can also help, at the cost of showing less
content at once. Software scaling cannot reproduce every source pixel in a
smaller physical pixel area.

Decoder logs may include padded codec dimensions that differ slightly from the
visible image dimensions. This is distinct from reducing the video resolution.
Compare the decoder format, displayed video area, and backing scale before
attributing soft text to a low-resolution stream.

The [Display P3 decoder workaround](Decoder.md) preserves the stream dimensions
and color metadata. It does not sharpen the image or change window scaling.
Compression can also affect detail; dimensions alone do not establish lossless
image quality.

## Compatibility check

```sh
make build
build/inspector
```

The inspector reports architecture, macOS build, framework versions, private
symbols and Objective-C method signatures. It accepts Intel macOS 15 or later
only when the required media and launch methods and keystore exports are present
and compatible. Package preparation and native startup require a passing result.

A passing interface report does not establish SIP compatibility. Native support
requires SIP disabled or a compatible partially enabled configuration on the
macOS host; fully enabled SIP is currently unsupported. See
[SIP configuration](Installation.md#system-integrity-protection-sip).

The inspector sets `compatible` from the host and interface checks. It leaves
`native_mirroring_verified` at `null` on every build. Confirm authentication,
video, audio and input in a live session.

The adapter repeats its interface checks before installing hooks. See
[Compatibility](../README.md#compatibility) for the accepted host and app versions.

Supporting another build requires reviewing function signatures and ownership,
checking socket binds and listener cancellation, and testing a connected media
session.

## Validation

```sh
make test
make media
```

The native media checks exercise translation rules, metadata and callback
preservation, tile counts and flag combinations with isolated recording functions.
They also verify that incompatible method signatures leave hooks unapplied.

Validate video, audio, input and reconnection on the affected devices after a
transport or decoder change.
