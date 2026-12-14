# Advanced camera settings

## Stream credentials

[RTSP streams](configuration.md) use TCP and Digest authentication. [JPEG snapshots](snapshots.md) use a dashboard session or API token.

Setup generates a separate stream login. To change it, open **Settings → RTSP credentials** and update each client. Stream passwords accept 1–63 printable ASCII characters. Changing the dashboard password leaves the stream login unchanged.

## Network and SSH

Leave automatic addressing (DHCP) on unless you’ve reserved an address. Use a local time server. For SSH, add an Ed25519 key and leave password login disabled.

## Camera profiles

Redact network names and identifiers from **Status** logs. Protect the [profile directory](../boards/defender-go-2k/rom-parapet.example) at `/rom/parapet`. It contains keys and password hashes.

## Optional card setup

Use a clean FAT32 or exFAT card and an unconfigured camera already running Parapet. Prepare a private copy of the [example](../boards/defender-go-2k/sd-card.example/parapet/import/setup.txt) **outside the source tree**. Replace every example credential. Store the result at `parapet/import/setup.txt` on the card. This file contains plaintext secrets. After a successful import the firmware removes the file and records the result under `parapet/import.done`. Deletion on flash media cannot guarantee erasure. Keep the card private.

The separate `dev.txt.example` illustrates temporary developer overrides. Leave it inactive in normal operation. These overrides can disable streaming or the watchdog.
