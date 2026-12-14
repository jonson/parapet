# Firmware

By default, the camera accepts only updates signed by Parapet. It verifies them locally with a built-in public key, even when internet access is blocked.

## Signed updates

**Signed** in the dashboard preview means the file includes a signature. After upload, the camera verifies the signature against its trusted keys. It rejects the update if the signer is unknown or the file has changed since signing.

## Custom signing keys

Under **Settings → Firmware → Firmware security**, you can add a public key for your own builds or a third-party project. This lets the camera accept updates from that signer alongside official releases.

Check the key’s SHA-256 fingerprint against a trusted copy. Anyone with the matching private key can sign firmware that runs with full control of the camera.

## Unsigned firmware

**Allow unsigned firmware** is off by default. When enabled, the camera also accepts packages explicitly marked **Unsigned**. It still rejects invalid signatures and unknown signers.

Unsigned firmware has the same access to video, settings and credentials as an official release. Turning the option off later can’t undo changes made by that firmware.

## Automatic rollback

The camera keeps the previous version while it tries the update. Both the dashboard and RTSP service must respond to three consecutive checks. If the update fails to pass within three minutes, the camera requests a restart and returns to the previous trusted version on the next boot.

Rollback keeps your current settings. If the camera stays offline, see [Failed updates](recovery.md#failed-updates).

## Restore stock firmware

Both update slots run Parapet. To return to Defender software, see [Restore stock firmware on the GO 2K](devices/defender-go-2k-restore.md).
