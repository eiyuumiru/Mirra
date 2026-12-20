<div align="center">

<img src="docs/images/icon.png" alt="Mirra icon" width="112" height="112">

# Mirra

**Your iPhone. On your Hackintosh.**

A native macOS companion for Apple's iPhone Mirroring on Hackintosh.

[Get started](#get-started) · [Compatibility](#compatibility) · [Screenshots](#screenshots) · [Build](#build-from-source) · [Documentation](#documentation)

**Experimental · v0.2.2 · Intel-based Macs**

<p>
  <a href="https://ko-fi.com/eiyuumiru"><img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Support Mirra on Ko-fi"></a>
</p>

![Mirra](docs/images/app-dark.png)

</div>

Mirra prepares a separate jailbroken iPhone as a bridge and keeps its connection
available in the background. Apple's iPhone Mirroring app provides the screen,
keyboard, pointer and authentication. **The iPhone you mirror does not need a
jailbreak.**

## Experimental status

Mirra is an independent community project and is not affiliated with Apple.

Mirra is experimental and provides a best-effort compatibility workaround. It
adapts macOS software interfaces and delegates selected cryptographic operations
to the bridge. It does not recreate a complete T2 chip or provide equivalent hardware
security guarantees. It may not work on your devices even when the listed
requirements are met. Compatibility, features and performance depend on devices,
software, drivers and network conditions. Updates may break functionality.

## Features

- Guided bridge pairing by token, with verified SSH setup for a new bridge.
- Background support with recovery after bridge connection failures.
- Connection checks before opening iPhone Mirroring.
- Native error dialogs with optional logs.
- System, Light and Dark appearance options.
- Dated logs with seven-day retention and an **Open log folder** action.

## How it works

```mermaid
flowchart LR
    A[Mirra] -->|Paired bridge service over Wi-Fi or USB| B[Jailbroken bridge iPhone]
    B -->|Cryptographic operations| A
    A --> C[Apple's iPhone Mirroring]
    C <-->|Screen and input| D[Your iPhone]
```

The bridge and the iPhone you mirror are separate devices. Apple's account,
pairing and authentication requirements still apply. SSH installs or updates the
bridge service; paired sessions use its authenticated TLS connection.

## Get started

Check [host compatibility](#compatibility), including the
[SIP requirement](docs/Installation.md#system-integrity-protection-sip), before setup.

1. Get the app DMG from [Releases](https://github.com/eiyuumiru/Mirra/releases)
   or the maintainer.
2. Open the DMG, drag **Mirra.app** onto **Applications**, then eject the image.
3. In **Setup**, choose **Connect to an Existing iPhone** to pair over Wi-Fi
   or USB with the token from the phone’s **Settings → Mirra Bridge**.
   To install Mirra Bridge, choose **Set Up a New iPhone** and follow the SSH
   setup on a separate jailbroken iPhone running **iOS 15 or later** with OpenSSH
   and `ldid`.
4. Choose **Finish Setup** to activate the verified bridge.
5. Keep the iPhone you want to mirror locked and nearby with Wi-Fi and Bluetooth
   enabled. Open Apple's **iPhone Mirroring** directly, or choose **Connect**
   in Mirra, and complete Apple's authentication.

The app includes Python and its helpers. Upgrading from v0.2.1? Follow the
[update steps](docs/Installation.md#update-the-app) for background support on
the Mac and Mirra Bridge on the phone.

The sidebar provides **Setup**, **Settings** for service and appearance controls,
and **Logs** for diagnostics.
Your saved setup survives app updates. Closing the Mirra window leaves background
support running. See the [app guide](docs/App.md) for details.

## Compatibility

Mirra targets Intel-based Macs running macOS 15 or later. It checks the required
private framework interfaces before starting support; an OS version alone does
not establish compatibility. Sequoia support is experimental and still needs a live connection
test. The verified reference remains macOS 26.7.2 (`25G332`) with iPhone Mirroring
1.6 (`98.5`).

**Mirra currently does not work with System Integrity Protection (SIP) fully enabled.**
Disable SIP or use a compatible partially enabled configuration on the macOS
host before setting up native support. See
[SIP configuration](docs/Installation.md#system-integrity-protection-sip).

| Component | Requirement |
| --- | --- |
| Host | Intel `x86_64`, macOS 15 or later with compatible private interfaces |
| SIP on the host | Disabled or a compatible partially enabled configuration; fully enabled SIP is currently unsupported |
| Apple app | Apple's installed iPhone Mirroring 1.x system app |
| Bridge | Compatible jailbroken iPhone running **iOS 15 or later**, with OpenSSH and `ldid`; see [Bridge compatibility](docs/Bridges.md) |
| Target iPhone | Meets [Apple's iPhone Mirroring requirements](https://support.apple.com/en-us/120421) |
| Wi-Fi | Working AWDL support |
| Bluetooth | Working BLE discovery and return authentication; working Handoff alone does not verify Mirroring |
| Video | Working H.264 VideoToolbox decoding |

Hackintosh hosts are outside Apple's officially supported configuration.
Bridge compatibility depends on the device, jailbreak and available system APIs.
**RootHide is currently unsupported.** See the
[compatibility matrix](docs/Compatibility.md) for driver families, bridge SEP
requirements and the limits of the available test evidence.
Display quality and performance depend on the network and decoder; full-resolution
rendering is not guaranteed. See [Media](docs/Media.md) and [Decoder](docs/Decoder.md)
for technical details.

## Screenshots

| Home | Settings |
| --- | --- |
| ![Mirra home](docs/images/app-dark.png) | ![Mirra settings](docs/images/settings.png) |

| Spotify | YouTube |
| --- | --- |
| ![Spotify in iPhone Mirroring](docs/images/mirroring-spotify.png) | ![YouTube in iPhone Mirroring](docs/images/mirroring-video.png) |

## Build from source

Use Python 3.9 or later, Rust with Cargo, and Apple's Command Line Tools and SDKs
with the required framework stubs. See [Building](docs/Build.md) for requirements and checks.

```sh
make app
```

The app is available at `build/Mirra.app`. To create the DMG:

```sh
make package
```

The build downloads a pinned Python runtime and includes its upstream notices.
Packaging produces `Mirra-v<version>.dmg` with an Applications shortcut.
GitHub's **Source code** downloads provide the source for each tagged release.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| SIP fully enabled | Use disabled or compatible partially enabled SIP; see [Installation](docs/Installation.md#system-integrity-protection-sip) |
| Waiting for the bridge | Active jailbreak, bridge service and the selected Wi-Fi address or USB device |
| iPhone not found | Target lock state, proximity, Wi-Fi, Bluetooth and Apple Account |
| Bridge ready but Mirroring fails | Apple's connection error and logs from the same attempt |
| macOS blocked Mirroring support | [Library Validation and host compatibility](docs/Installation.md#macos-blocked-mirroring-support) |
| `wifip2pd` reports an `NSDate` instead of an `NSString` | [AWDL reservation logs](docs/Media.md#awdl-reservation-type-errors) |
| Blank or interrupted video | Wi-Fi/AWDL, decoder logs and [decoder compatibility](docs/Decoder.md) |
| Duplicate Launchpad entries | Keep one installed app and archive development copies |

For a bug report, include your configuration and relevant logs as described in
[Contributing](CONTRIBUTING.md).

## Documentation

| Guide | Contents |
| --- | --- |
| [App](docs/App.md) · [Installation](docs/Installation.md) | Setup, connection, settings and updates |
| [Bridges](docs/Bridges.md) · [Configuration](docs/Configuration.md) | Device requirements and connection profiles |
| [Compatibility matrix](docs/Compatibility.md) | OS, graphics, Wi-Fi, Bluetooth, bridge and target limits |
| [Connection checks](docs/Preflight.md) | Bridge readiness and connection errors |
| [Decoder](docs/Decoder.md) · [Media](docs/Media.md) | Video and transport compatibility |
| [Architecture](docs/Architecture.md) · [Service](docs/Service.md) | Components and background support |
| [Build](docs/Build.md) · [Distribution](docs/Distribution.md) | Building, tests and packages |
| [Release](docs/Release.md) · [Screenshots](docs/Screenshots.md) | Release preparation and demo images |
| [Publishing](docs/Publishing.md) · [Roadmap](docs/Roadmap.md) | Distribution considerations and testing priorities |

## Support the project

If Mirra is useful to you, support its development on [Ko-fi](https://ko-fi.com/eiyuumiru).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for bug reports and development guidance.
For security issues, follow [SECURITY.md](SECURITY.md).

## License and acknowledgments

Mirra's original source and artwork use the [MIT License](LICENSE).

[@OiviaDesu](https://github.com/OiviaDesu) contributed the keystore symbol map,
fallback lookup and device self-check in [PR #4](https://github.com/eiyuumiru/Mirra/pull/4).
The same contributor provided the OCLP RemoteScreen service repair and device
validation reports, and corrected its exported-symbol lookup in
[PR #5](https://github.com/eiyuumiru/Mirra/pull/5). Adapted commits retain
co-author credit.

[MtkWireless](https://github.com/Dino-VN/MtkWireless) and the
[HighDelay NVIDIA driver](https://github.com/HighDelay/nvidia-macos-driver/releases)
are external projects with their own installation instructions and terms.
Apple's application and system frameworks remain Apple's property. Bundled
Python components retain their upstream licenses; see [NOTICE.md](NOTICE.md).
