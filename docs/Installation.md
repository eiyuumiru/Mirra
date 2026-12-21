# Installation

## Install the app

1. Get `Mirra-v<version>.dmg` from [Releases](https://github.com/eiyuumiru/Mirra/releases)
   or the maintainer. Verify its checksum when one is supplied.
2. Open the image and drag **Mirra.app** onto **Applications**.
3. Wait for copying to finish, eject the image and open **Mirra** from Applications.
4. Follow bridge setup and choose **Connect**.

Python and the required helpers are included. Check
[Compatibility](../README.md#compatibility) before installing.

GitHub's **Source code** downloads are for [building the app](Build.md).

## System Integrity Protection (SIP)

Mirra currently does not work with SIP fully enabled on the macOS host.
Before setting up native support, disable SIP or use a compatible partially
enabled configuration that allows Mirra's support components to run.

Check the current SIP status in Terminal:

```sh
csrutil status
```

## macOS security prompts

Check the release notes for the signing and notarization status of your DMG.
The v0.2.1 release used Mirra's self-signed certificate and lacked Apple
notarization. Self-signing provides a consistent signing identity, but does
not establish Apple trust or guarantee that macOS will retain a previous
approval after an update. Local builds use ad-hoc signing.

If macOS blocks a trusted copy, **System Settings → Privacy & Security** may offer
**Open Anyway** after an attempted launch. Follow
[Apple's security guidance](https://support.apple.com/en-us/102445);
do not disable Gatekeeper globally.

## macOS blocked Mirroring support

Apple's [Library Validation](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.disable-library-validation)
checks libraries inside the receiving app. Approving Mirra at first launch
does not give its libraries Apple's platform identity. The v0.2.1 disk image
used the Mirra certificate for the app and its adapters. A missing Team ID
alone cannot tell you whether macOS rejected them.

On the [Mac in issue #9](https://github.com/eiyuumiru/Mirra/issues/9), the kernel
rejected both `sockets.dylib` and `media.dylib` in iPhone Mirroring. The bridge
still answered. The [RemoteScreen repair](Media.md#oclp-remotescreen-service-repair)
requires the media adapter to load before the first Wi-Fi reservation.
That host configuration is unsupported. The reporter also observed loss of
DRM playback with system-wide AMFI changes. Keep AMFI enabled.

When Mirra sees the kernel reject a current adapter because iPhone Mirroring
is a platform binary, it records the failure for that support session.
The next status refresh shows **macOS blocked Mirroring support**. Connect
also checks the last two minutes of available kernel logs in case Mirra
missed the live event. A first launch or a launch from Finder can still
crash. Missing or redacted logs are inconclusive.
Keep the existing pairing and include the macOS build, Wi-Fi patch version
and rejection message in the issue, with private paths removed.

## Set up the bridge

Use a separate jailbroken iPhone running **iOS 15 or later**, with OpenSSH and
`ldid`. Mirra verifies its SSH
identity, installs a helper and prepares the bridge's certificate. The target
iPhone is selected through Apple's iPhone Mirroring app.

See the [app guide](App.md) for guided setup, [Bridge compatibility](Bridges.md)
for jailbreak requirements, or [Bridge setup](Setup.md) for the CLI alternative.

Wi-Fi and video drivers are installed separately. Follow the relevant
[MtkWireless](https://github.com/Dino-VN/MtkWireless) or
[HighDelay NVIDIA driver](https://github.com/HighDelay/nvidia-macos-driver/releases)
documentation when using those projects.

## Import saved setup

In Settings, stop support and choose **Import…**. Select the saved `ready.json`.
Its SSH files and certificate must still exist and belong to the intended
bridge. Installation copies them into Mirra's private service package.

## Update the app

Quit Mirra, open the new DMG and drag Mirra.app to Applications, replacing the
earlier copy when Finder asks. Eject the image and open the updated app. Keep
one installed copy to avoid duplicate Launchpad entries.

Saved setup and logs live separately in Application Support. If you already
installed v0.2.2 build 37, download the updated v0.2.2 DMG and replace the app
to get build 38. Then update Mac support from revision 56 to 57.

1. On the Mac, choose **Update and Connect** in Setup or **Update Support**
   in Settings. Mirra refreshes the background service and adapters using
   your saved bridge profile.
2. If Mirra offers **Update Bridge**, use a Mac with saved, verified SSH
   access to the bridge. The phone service restarts and keeps the pairing
   token, certificate and saved Macs. On a Mac paired by token alone, choose
   **Refresh Status** in Settings after the other Mac finishes the update.

See [Background support](Service.md) for command-line updates. The optional
[OCLP wireless rebuild](Media.md#building-the-oclp-wrapper-for-issue-9) is a
separate procedure for maintainers.

## Troubleshooting

- **SIP fully enabled:** use disabled or compatible partially enabled SIP before starting support.
- **Host or framework rejected:** inspect the compatibility report; see [Media](Media.md).
- **SSH host-key mismatch:** verify the bridge's identity and configured fingerprint.
- **Forwarding port occupied:** stop the competing proxy or use the existing verified forwarder.
- **Helper cannot launch:** check signing, permissions and [jailbreak paths](Bridges.md).
- **Certificate mismatch:** use the bridge profile and its matching certificate.
- **Bridge ready but no screen:** check the target's lock state and Apple's connection error.

Use Settings to open the logs from the failing attempt.
