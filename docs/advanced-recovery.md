# Advanced recovery

For installation issues, see the [guide for your camera](devices/README.md). For Wi-Fi or RTSP issues, see [troubleshooting](recovery.md).

## Before updating

Check the installed base, [build inputs](building.md), checksum and [signing key](../SECURITY.md). Use stable power and a reliable local connection.

Compare checksums from independent flash reads. Save the partition map, working image, profile and matching build inputs privately. Verify the backup on another machine and rehearse restoration offline.

Dashboard updates require a running application. If the camera won’t boot, use a tested recovery method for this board. Recovery can require opening the case and external programming. There’s no universal rescue image. Leave the bootstrap, bootloader and environment intact. Keep stock software isolated from the internet.

## Failed application trial

An unconfirmed trial falls back to the previous confirmed slot at the next boot. Rollback can’t repair the shared base or reverse profile changes.

An early hang can stop the software timer before the hardware watchdog starts. If the camera stays unresponsive well past the three-minute trial window, power cycle once to select the previous slot. Diagnose the failure before retrying.

## Rebuild a missing recovery image offline

The [recovery utility](../tools/update/recover_local.py) rebuilds `recovery.sqfs`, the initial two-slot Parapet image, offline. Later updates and your profile are separate. Use Linux with Python 3, OpenSSL 3 and SquashFS tools.

Set `BACKUP` to the complete factory application backup, `MAP` to the signed `compatible.map` from the same release, `PUBLIC_KEY` to an independently trusted Ed25519 public PEM and `PRIVATE` to an existing private directory. Run from the project root.

```sh
python3 tools/update/recover_local.py "$BACKUP" "$MAP" "$PUBLIC_KEY" "$PRIVATE/recovery.sqfs"
```

The utility checks the signed map, 24 local files and image hash. File-based maps recreate the compressed blocks with `mksquashfs`. Legacy maps also require an exact backup digest. It reads back the new file and refuses to overwrite existing files. The destination must support atomic no-replace rename or hard links.

Compare the printed SHA-256 with the original image digest. Keep the image private because it contains factory components. Physical recovery from removable media remains unverified.

## Return to official updates

Install a newer official application for this base, even if both slots are unsigned. Wait for health confirmation before disabling unsigned updates and removing extra keys individually. Install another newer official build to restore the second slot.

Factory reset requires a confirmed official application and clears owner trust. Rerunning setup preserves trust.

With missing or damaged policy, only official applications can boot. Without an eligible confirmed slot, use independent recovery and a verified signed initial image. If untrusted code ran, restore trusted software and settings, verify the boot chain independently and rotate exposed credentials.

## Replace an older base

Application updates can’t change the selector. Base replacement has no rollback during the write. Use stable power and a tested independent recovery environment.

1. Verify two reads of the complete original application partition, profile and policy. Keep the partition map, boot-chain hashes and restore tools. Rehearse restoration.
2. Reconstruct the new image offline with the trusted release public key. Compare it byte for byte with the intended image and verify the signed initial application.
3. From trusted recovery, unmount the application partition and replace only that partition. Verify full readback including erased padding.
4. Cold boot and check release-only settings, profile, streams and a signed update. If migration fails, restore the original partition and matching settings from independent recovery, verify them and reboot.
