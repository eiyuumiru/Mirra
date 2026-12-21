# Changelog

## 0.2.2

- Build 38 recognizes Library Validation messages with a process ID and
  remembers confirmed platform rejections found in recent logs for the
  current session (#9).
- Recover stale launch and decoder state during setup and updates. Recheck
  ownership before replacing support and identify the component that still
  needs cleanup (#10).
- Report **macOS blocked Mirroring support** when Library Validation rejects
  an adapter in the current support session. Connect checks recent kernel logs
  before another launch. Update Bridge stays available to Macs with verified
  SSH access during a rejection. See [issue #9](docs/Installation.md#macos-blocked-mirroring-support).
- Resolve locally loaded WiFiPeerToPeer exports and guard the RemoteScreen
  identifier during both AWDL reservation and configuration. Add diagnostics
  for the [type mismatch in issue #10](docs/Media.md#awdl-reservation-type-errors).
- Add a [source tool and offline checks](docs/Media.md#building-the-oclp-wrapper-for-issue-9)
  for rebuilding affected OCLP Modern Wireless wrappers with a string export.
  Deploying a rebuilt wireless payload requires a separate OCLP update.
- Check the active AVConference import and VideoProcessing export on every
  Intel build. Report live media interfaces and isolate notification policy
  queries so an unavailable probe leaves the other diagnostics usable.
- Resolve missing iOS 15 keystore functions from the running images and dyld
  cache. Revalidate saved symbol records against the active cache on restart.
  Show the active Wi-Fi interface's IPv4 address in Mirra Bridge settings.
- Check required keystore functions before installing a bridge update and
  after restarting it. Attempt to restore the previous executable if the
  restarted service fails verification.
- Refresh the Mirra Bridge icon and Settings pane during installation and
  updates on phones with PreferenceLoader. Select arm64 or arm64e to match
  the phone’s Settings app. Show the running bridge revision and reveal
  the pairing token on demand.

Upgrading from v0.2.1 or v0.2.2 build 37 refreshes Mac support to revision 57 and offers Mirra
Bridge revision 4 through verified SSH. See [Update the app](docs/Installation.md#update-the-app).

Local validation passed 461 Python tests, 417 Rust workspace tests, the
separate Rust decoder profile probe, 43 Swift interface checks and 133 endpoint
protocol scenarios. Both affected PatcherSupportPkg 2.0.10 wrappers passed
offline reservation and secure coding checks. A local build 38 upgrade from
revision 56 displayed a live iPhone screen on macOS 26.7.3. The affected OCLP
hosts and the updated iOS 15 resolver still need hardware verification.

## 0.2.1

- Select the decoder compatibility route from the installed AVConference and
  VideoProcessing binaries instead of a fixed list of macOS builds, so Intel
  hosts on other macOS 26 builds, such as 26.7.1 (`25G241`), are no longer forced
  to the normal decoder. Record the binary UUIDs and whether the build is
  verified, unverified or incompatible in `decoder-route.json`.
- Validate decoder hook arguments and pass unexpected calls through unchanged,
  and retry with Apple's original decoder options when the adapted creation fails.

Validation passed the Rust workspace tests, 432 Python regressions and 28 decoder
hook cases. The binary check matches the verified pair on `25G342`; a fresh
physical-device mirroring test on an unverified build was not performed. Local
builds use ad-hoc signing and are not notarized.

## 0.2.0

- Replace the legacy macOS interface with SwiftUI, including guided pairing,
  service settings and diagnostics.
- Move runtime bridge communication, keystore operations and native service
  lifecycle control to the Rust CLI. Keep the Python setup and installation
  dependencies and the Objective-C endpoint and native hooks that remain active.
- Add persistent Mirra Bridge service pairing over Wi-Fi or USB using the token
  in the phone's Settings. Install and update the service through verified SSH,
  preserve pairing credentials during updates, and support certificate renewal.
- Remove superseded Python entry points, the retired CLI shim, unused probes and
  native experiments. Include all Rust modules in source exports and check their
  completeness.
- Restore endpoint and keystore fixture builds. Interrupt stalled Python bridge
  requests during shutdown and update regressions for the service transport.
- Preserve existing support when an older SSH profile needs service pairing or a
  replacement token or certificate is missing, before stopping support or
  restoring sharingd.

Validation passed 406 Rust tests, 422 Python regressions, 36 Swift interface
checks, 133 endpoint protocol scenarios and the native authorization, keystore,
symbol, AWDL, compatibility, environment, decoder, certificate and media checks.
The app builds with its bundled runtime; signatures, hash manifests, source
exports and deployment targets are checked locally. These checks do not replace
a fresh physical-device mirroring test or expand the documented compatibility
limits. Local builds use ad-hoc signing and are not notarized.

## 0.1.3

- Require a fresh iPhone Mirroring launch after background recovery replaces
  sharingd. Record and verify the replacement process lifetime, show the
  Command-Q instruction for an older owned app, and preserve that instruction
  during Connect preflight.
- Preserve endpoint transport failures in bridge health and reset replies.
  Distinguish timeouts, EOF, exited helpers and I/O failures without exposing
  request contents or replacing the first failure with a later cleanup error.

- Preserve the failed bridge keystore stage and native status during setup and
  diagnostics. Reuse attested-key validation and reject malformed successful
  generation without publishing an identity or ready profile. This improves
  diagnosis; it does not bypass SEP restrictions.
- Reject unusable native signatures, session handles and session output while
  preserving native failures and valid empty output. Validate request field
  types before dispatch and allow signing when the session limit is reached.
- Enforce the signing identity size limit after platform adaptation, and add
  host fixtures for endpoint protocol and wire-format boundaries. These checks
  do not establish compatibility with additional iOS builds or devices.
- Add optional read-only host observations through `doctor.py --hardware` for
  Metal, actual H.264 fixture decoding, Bluetooth controller fields, selected
  loaded driver versions, Wi-Fi controller/interface bindings, directly matched
  PCI IDs, AWDL/LLW and SIP. Record the fixture's GPU name when available. Capture
  one host snapshot per app logging session, save it in dated native logs and
  retain it for Copy. Keep observations separate from connection readiness and
  preserve unknown results.
- Distinguish decoder-hook readiness from actual session creation in saved
  diagnostics. Preserve the native creation status and process ID without
  treating session creation as proof of frame delivery or presentation.
- Correct RootHide compatibility guidance: its path handling remains in the
  code, but RootHide is currently unsupported. Document driver, bridge and
  target limits in the [compatibility matrix](docs/Compatibility.md).
- Distribute the app with a persistent self-signed certificate. The certificate
  is not an Apple Developer ID, and the app is not notarized; Gatekeeper warnings
  can still appear. Local builds continue to use ad-hoc signing.

Validation passed 402 Python regressions, 282 native interface checks, 127
endpoint protocol scenarios and the native symbol, AWDL, graphics, compatibility,
decoder, keystore, certificate, media and authorization checks. Interface Paste
validation now uses the fixture's private clipboard. These checks do not establish
compatibility with additional devices, jailbreaks or macOS builds. See
[Compatibility](docs/Compatibility.md) for the experimental support limits.

## 0.1.2

- Correct the OCLP RemoteScreen export lookup through `dlsym`, contributed by
  [@OiviaDesu](https://github.com/OiviaDesu) in
  [PR #5](https://github.com/eiyuumiru/Mirra/pull/5). The earlier lookup used the
  Mach-O underscore prefix and could miss the export, leaving the reported
  Mirroring crash after bridge setup unchanged. The existing exact-stub, method
  signature and object-ownership guards remain in place.
- Extend the existing keystore loader's missing-symbol discovery to every iOS 15
  build, including arm64e caches. Keep exported symbols first and the existing
  verified `19H422` map, then resolve functions from loaded image tables or the
  active dyld cache's inline or companion symbol data. Check UUIDs, file metadata,
  table bounds, executable sections and function addresses before using them.
  The bridge protocol, certificate operations and missing-symbol errors are
  preserved. See [Keystore loading](docs/KeyStore.md) for limits and attribution.
- Recover an abandoned sharingd registration when its recorded runtime directory
  or plist has disappeared. Verify the private journal and loaded job's exact
  adapter and log paths, then confirm restoration of the original registration
  before clearing recovery state. Keep live-owner, child-process, session-lock
  and workspace-lease checks. Recover stopped support before updating it while
  preserving the saved bridge and failed-attempt diagnostics.
- Wait when Apple's iPhone Mirroring is already open before support starts,
  then continue automatically in the same support process after the app quits.
  Show a Command-Q instruction with Check again and Stop. Preserve deliberate
  recovery for failed or interrupted preparation and existing ownership and
  abandoned-session cleanup checks.

The AWDL fixtures now exercise the public class and exported-symbol lookup, so
the previous underscored lookup fails the regression check. @OiviaDesu reported
a successful connection with the OCLP correction on the affected MacBookPro10,1
(`25G332`) and iPhone8,2 bridge (`19H422`). That local retest is recorded in
[issue #3](https://github.com/eiyuumiru/Mirra/issues/3#issuecomment-6787375682).
The broader iOS 15 discovery and missing-runtime recovery have fixture validation;
physical-device confirmation on other iOS 15 builds and the affected recovery
configuration is still needed. Startup waiting, cancellation and failure
preservation have process and fixture validation; login-restoration and device
retesting of the rebuilt DMG are still needed. Bridge iPhones require a
compatible active jailbreak and **iOS 15 or later**.

On the macOS host, Mirra requires SIP disabled or a compatible partially enabled
configuration. Fully enabled SIP is currently unsupported. See
[SIP configuration](docs/Installation.md#system-integrity-protection-sip).

## 0.1.1

- Recover pending app-launch, decoder and sharing sessions before updating
  stopped support, preserving ownership checks and the saved bridge setup.
- Fix control-error logging so an unsuccessful action returns its error reply
  without a second Python exception.
- Pause failed startup attempts instead of repeating permission prompts, and
  verify cleanup before trying to restore launch support.
- Place default rootless bridge helpers inside the detected jailbreak bootstrap,
  preserving existing deployments, custom roots and RootHide handling.
- Distinguish unreachable SSH routes, refused ports and missing responses while
  preserving host-key verification.
- Extend the existing keystore loader with the guarded symbol-map fallback and
  shared device self-check, contributed by [@OiviaDesu](https://github.com/OiviaDesu)
  in [PR #4](https://github.com/eiyuumiru/Mirra/pull/4). See [Keystore loading](docs/KeyStore.md).
- Repair the known OCLP RemoteScreen constant stub with guarded method patching,
  based on [@OiviaDesu](https://github.com/OiviaDesu)'s
  [PR #4](https://github.com/eiyuumiru/Mirra/pull/4) repair.
- Target Intel macOS 15 or later for the app and every bundled macOS helper.
  Verify binary deployment targets during app building and packaging.
- Allow experimental Sequoia setup with Apple's Mirroring 1.x app when the
  required private interfaces match. Keep the tested Tahoe decoder policy.
- Apply automatic decoder compatibility to Display P3/FLS H.264 streams on the
  supported Intel build, regardless of Mac model. This addresses connection
  failures where video arrives but decoder creation repeatedly returns `-8969`.
- Preserve bridge support while AVConference is idle or restarting, and wait for
  a fresh decoder hook marker before reporting an active decoder as ready.
- Restore the original AVConference registration before an automatic decoder
  fallback after a failed route change.

Bridge iPhones require **iOS 15 or later** and a compatible active jailbreak.
Sequoia connections and the integrated iOS 15 keystore fallback still need
device validation.

## 0.1.0

- Guided SSH and USB bridge setup, host-key verification and certificate preparation.
- Rootless deployment and experimental RootHide path handling. RootHide remains
  unsupported; see [Bridge compatibility](docs/Bridges.md).
- Background service with connection recovery and verified cleanup.
- Media transport and decoder compatibility adapters.
- Compact interface with Settings, appearance options and native error dialogs.
- Live logs, dated files, seven-day retention and a log-folder action.
- App version in Settings and About.
- DMG installation with an Applications shortcut and a bundled Python runtime.
- Documentation, demo images, GitHub source downloads and third-party notices.
