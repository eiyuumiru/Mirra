# Decoder compatibility

Mirra can apply a compatibility hook for H.264 decoder creation failures on the
FLS software path with Display P3 streams. Automatic selection uses the incoming
stream's color metadata and decoder options, not the Mac model or display settings.

## Automatic selection

On Intel Macs, native support inspects the actual binaries with `dyld_info`
rather than trusting a macOS build number. The compatibility hook is loaded when
AVConference imports `_VCPDecompressionSessionCreate` from VideoProcessing and
VideoProcessing exports it. The host profile records both UUIDs and these two
checks as `binaries`.

The decision is logged as `verification`. `verified` means the build (`25G332`,
`25G342`) or the exact AVConference/VideoProcessing UUID pair was tested on a
real stream. `unverified` means the binaries are compatible but new to Mirra,
for example another macOS 26 build; the hook is still loaded. `incompatible`
means the symbol link is missing or could not be inspected, and `auto` uses the
normal route.

The hook removes `NegotiationDetails` only for H.264 streams whose options contain
`FLS` and whose SPS identifies Display P3 (color primaries 12). Other streams and
options pass through unchanged. The hook validates its arguments and passes
through on anything unexpected, logging `skipped=<reason>`. If the adapted create
call fails, it retries with the original specification and logs `fallback=1`.
The selected policy and actual decoder results are recorded in the logs.
Non-Intel hosts use the normal route. This includes macOS 15 unless its binaries
pass the same check: accepting a host's media interfaces alone does not enable
the hook.

If automatic setup cannot unload AVConference, Mirra restores and verifies
Apple's original service before continuing with the normal decoder. The logs
record the launchctl exit status, rejection text, and fallback. This permits
the rest of native support to start; it does not establish successful video
decoding. A Display P3/FLS problem can still require the compatibility hook.
Unverified restoration still stops startup, and an explicit `no_fls` request
does not fall back silently.

The advanced `host.decoder_route` setting accepts:

| Value | Behavior |
| --- | --- |
| `auto` | Handle Display P3/FLS H.264 streams when AVConference imports the interposed call (verified or unverified binaries) |
| `normal` | Use the normal decoder route |
| `no_fls` | Remove `NegotiationDetails` for all H.264 streams; fails on a host whose binaries are incompatible |

Apply profile changes through [Configuration](Configuration.md). The setting
controls decoder compatibility rather than image sharpening or output resolution.

## Hook behavior

The temporary `avconferenced` process loads `decoder-route.dylib`. At
`VCPDecompressionSessionCreate`, the hook copies the H.264 decoder specification,
removes `NegotiationDetails` when the selected policy matches, and calls the
original function. Compressed samples, format, pixel-buffer attributes, callbacks
and color metadata are preserved.
The hook does not force a hardware preference.

The FLS path has produced decoder-creation status `-8969` for Display P3 streams
on both laptop and desktop profiles, including after the outer session was created.
Inspect the actual decoder result and hardware-property query when diagnosing
a host; a loaded hook alone does not establish successful decoding.

## Lifetime and restoration

The route remains active while background support runs, including after the
Mirra window closes. **Stop** ends it. A guardian restores Apple's AVConference
registration after a normal stop or verified supervisor failure.

An idle AVConference job remains registered for the next connection. When macOS
starts a new decoder process, support waits for its hook marker without restarting
the bridge. Unavailable observations defer readiness and are checked again.

Recovery verifies the owned configuration and defers on observation errors.
Pending recovery records prevent replacing an installed package before cleanup
finishes. Apple's application and launch plist on disk are not edited.

## Logs

Open Settings and choose **Show log**. Decoder messages include the route,
hook-loaded process, stream dimensions/color information, creation status,
whether creation returned a session, and available hardware-property results.
The saved decoder state also summarizes the latest captured creation with its
process ID. A fresh hook marker clears earlier creation evidence. Hook readiness
means the hook loaded; successful creation means a session was returned. Neither
establishes frame delivery or presentation, which remain unknown in the native
summary. An unavailable query remains unknown.

Dated native logs use the app's seven-day retention policy. Compressed video
is not recorded. See [App logs](App.md#logs) and [Media](Media.md).

The optional [host observations](Compatibility.md#optional-host-observations)
decode a 64×64 Baseline H.264 fixture through public VideoToolbox with default
and hardware-required sessions. This distinguishes session creation from an
actual decoded frame, but does not exercise Apple's Display P3/FLS path, the
target's stream, sustained frame rate or native Mirroring rendering.
