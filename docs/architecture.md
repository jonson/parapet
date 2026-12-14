# How Parapet works

The stock root filesystem mounts the read-only base at `/ipc` and launches the [boot script](../firmware/reuse/boot.sh). It asks the [selector](../firmware/reuse/reuse.c) for a verified application, extracts it into RAM at `/tmp/application` and runs [setup.sh](../firmware/appfs/setup.sh). The path `/ipc/parapet` points to the selected services in RAM. The application stops the inherited network services, loads the media modules, prepares Wi-Fi and supervises the camera processes. The vendor camera application is absent from the image.

```text
SC3336P → ISP → VPU → encoder → streamd → RTSP clients
              ↑          ↓          ↳ browser video and JPEG
             osd       two channels        ↑
                                         webd
                                           ↓
                                   configuration hook
```

## Image pipeline

[Replay](../firmware/media/replay/parapet-replay.c) initializes the sensor and image processor using [board-specific register tables and driver requests](reverse-engineering.md). The process allocates fresh video buffers and translates addresses into those allocations. Raw addresses from another process are invalid. Driver revisions can change these layouts.

The [exposure controller](../firmware/media/replay/ae.h) samples a grid of 16 × 16 pixel blocks. It adjusts exposure time and gain, uses neutral midtones for white balance and applies hysteresis to avoid rapid day/night changes. With anti-flicker enabled it chooses exposure periods appropriate to the mains frequency. Overlay layer numbers are shared across the two channels, so each channel needs a distinct layer.

## Streaming and control

The hardware exposes one queue for both video channels. A single encoder worker reads it. The parent owns the memory and distributes frames by channel, so a slow viewer cannot stall all clients. The parent can clean up stale channel state before restarting a worker. The diagnostic encoder tap is separate and stays idle during normal streaming.

**Status → Stream viewers** separates RTSP playback on each channel from signed-in idle connections and pending logins. A paused session is idle. Each rejected login increments a counter that resets when the streaming service starts. The server closes the connection after sending the rejection and gives an unauthenticated client five seconds to complete the Digest handshake.

When all eight RTSP connections are occupied, one extra loopback connection can complete a single OPTIONS request. This lets the watchdog and updater exercise the normal RTSP parser at capacity. Health checks still require a successful response.

The Zig dashboard embeds the [branding assets](../branding/) and [browser code](../firmware/services/webd/assets/). After authentication it can transfer an HTTP socket to the streaming service over a Unix socket. The browser plays fragmented MP4 via Media Source Extensions. The [configuration hook](../firmware/appfs/webd-hook.sh) applies persistent settings and restarts affected services.

## Two application slots

The 4,608 KiB application partition contains three erase-aligned areas. The partition table stays unchanged.

| Region | Offset (KiB) | Size (KiB) | Contents |
| --- | ---: | ---: | --- |
| Shared base | 0 | 2,304 | Read-only SquashFS, padding, factory components, boot script, selector and public key |
| Slot A | 2,304 | 1,152 | Initially confirmed application |
| Slot B | 3,456 | 1,152 | Initially erased |

The [packager](../tools/packaging/local_reuse.py) checks [24 factory files](../boards/defender-go-2k/factory.sha256) locally. It produces a signed reconstruction map that refers to verified files and compressed blocks in the original backup. The map omits the factory contents. Keep the assembled images private.

1. **Check.** The [OTA stage](../firmware/appfs/ota-stage.sh) checks the board, kernel, root filesystem, mount points and available RAM. For signed updates the selector verifies an Ed25519 signature over the format identifier, generation, payload length and SHA-256 hashes of the padded base and compressed application. A matching installed package returns `ALREADY`. A different package must have a higher generation.
2. **Write.** The updater runs in RAM, stops the services and unmounts the base. It erases only the inactive slot, writes and verifies the compressed application, then programs the package header last. The previous confirmed slot stays intact.
3. **Try once.** The selector requires a valid confirmed application. It picks the newest eligible generation and marks a fresh trial consumed before launching it. Each slot reserves three 256-byte pages for the package header, trial marker and confirmation marker. Partial markers never count as confirmation.
4. **Confirm or roll back.** Every five seconds the boot script checks for the running state, a successful dashboard HTTP response and a successful RTSP OPTIONS response. Three consecutive passes confirm the trial. If still unconfirmed after 180 seconds, the script requests a reboot. On the next boot an unconfirmed, consumed trial is skipped.

An update needs no card. The checks do not decode video or validate every saved setting. Both slots use the same persistent profile on MTD6. A rollback leaves profile changes in place. See [advanced recovery](advanced-recovery.md) for failures that affect both slots.

## Slot trust

The 144-byte header starts with a 64-byte Ed25519 signature followed by eight bytes of magic, little-endian uint32 generation and payload size, and the binary SHA-256 digests of the padded base and gzip payload. Signed packages use `GO2KAPP1` and sign the last 80 bytes. Explicit unsigned packages use `GO2KUNS1` and exactly 64 zero bytes in the signature field. Neither format can fall through to the other. The selector uses the same verifier for both upload paths, writes, readback, boot and confirmation. It reloads trust under an exclusive lock before writing. Recovery maps always require the built-in signature.

Stock init mounts JFFS2 before the base runs. The selector reads `/rom/parapet.trust` independently of profile directory swaps. A fixed-size, versioned record binds the policy to the exact base digest and has a SHA-256 checksum. Confirmed changes use a fresh file, file sync, rename, directory sync and readback. A leftover temporary file is ignored. A missing, unreadable, invalid or mismatched record means release-only. The RAM dashboard snapshot has no authority.

Only a confirmed running slot can change policy. The selector serializes changes against staging, installation, confirmation and reset. It rejects a proposal that would disqualify the running slot or activate a dormant newer slot. An older slot is eligible for fallback only while still trusted. The dashboard calls the application’s trust-only build of the selector with the base public key. It opens the application partition read-only and shares the selector lock. It saves and verifies the policy synchronously before reporting success. Existing bases can receive this behavior through an application update.
