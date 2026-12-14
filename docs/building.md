# Building and testing

Run these commands from a fresh copy on x86-64 Linux as an unprivileged user. No Git checkout, hardware or service account is needed. Tests use loopback sockets, local subprocesses and temporary files. Use a disposable environment, particularly for the headless browser test.

## Toolchain

Tested on Debian 13 with Zig **0.15.2**, GCC 14, Python 3.13, QEMU user 10.0, Chromium 156, FFmpeg 7.1 with libx264, OpenSSL 3.5, OpenSSH 10, GNU Make 4.4, SquashFS tools 4.6 and Bubblewrap 0.12. Put `zig` on PATH or set `ZIG` to its absolute executable path.

- Native packages include `build-essential libcrypt-dev file procps python3 chromium fonts-liberation ffmpeg openssl openssh-client`.
- For ARM tests add `qemu-user-static` providing `qemu-arm-static`. The target is ARMv7 Cortex-A7 with musl and hard-float ABI.
- Full builds also require `qemu-user-binfmt squashfs-tools bubblewrap bzip2 binutils util-linux`, enabled ARM binfmt registration, user namespaces and an executable temporary directory. The optional routing test uses `iproute2 util-linux curl` and network namespaces.
- To regenerate the optional OSD font, install `xfonts-base pcf2bdf`.

## Portable tests

Run either suite independently. Both generate synthetic media with FFmpeg, drive the real browser UI and use disposable profiles. Run them on a quiet host for timing-sensitive video tests.

```sh
sh tools/build/build-tools.sh host
sh tools/build/build-tools.sh arm
```

The host suite checks slot update packaging, recovery file handling, NOR behavior, seed handling, exposure control, setup, service protocols, mock encoder recovery and live playback. The ARM suite builds the services with Zig, runs their QEMU tests, exercises the entropy collector and repeats the dashboard checks. They write to `firmware/out/native/` and `firmware/out/arm-test/`. The test encoder records are empty. These builds are for simulation only.

To verify the checked-in font from its source package, run the following command.

```sh
python3 tools/build/gen-osd-font.py | cmp - firmware/common/osd_font.h
```

## Board media

The [six checked-in headers](reverse-engineering.md) are sufficient to cross-compile the replay and diagnostic encoder programs with Zig and GNU coreutils. This command verifies [the header checksums](../boards/defender-go-2k/media.sha256) and writes `firmware/out/parapet-replay` and `firmware/out/parapet-venc-tap`. It needs no camera, capture files or external inputs.

```sh
sh tools/build/build-media.sh
```

## Complete offline image

**External inputs required.** Put exactly the files named in [inputs.sha256](../boards/defender-go-2k/inputs.sha256) together in a trusted directory outside this tree. Never commit this directory or package its contents for distribution.

| Inputs | Purpose |
| --- | --- |
| `mtd3-rootfs.bin`, `mtd4-kernel.bin`, `mtd5-appfs.bin` | Full, untrimmed partitions from the compatible factory build. BusyBox and its libraries run in integration tests. The kernel is a compatibility fixture. The application partition supplies the drivers, firmware and wireless utilities. |
| `dropbear-2026.94.tar.bz2` | [Upstream source](../THIRD_PARTY.md) with bundled libraries. No download occurs during the build. |

Without authorized copies of the complete set, use the portable suites. Do not substitute files from similar devices. Set `PARAPET_INPUTS` to the absolute input directory.

### Create a local base

Use a dedicated Ed25519 key in a private directory outside the source tree. For a new development base only, the following commands create a fresh directory and key. Preserve both key files securely. Changing the key or rebuilding the base can make future updates incompatible.

```sh
private=$(mktemp -d "$HOME/parapet-keys.XXXXXXXX")
export PARAPET_SIGNING_KEY="$private/signing.pem"
openssl genpkey -algorithm Ed25519 -out "$PARAPET_SIGNING_KEY"
openssl pkey -in "$PARAPET_SIGNING_KEY" -pubout -out "$private/public.pem"
unset PARAPET_BASE
VER=26.12-SNAPSHOT GENERATION=57 BUILD_ID=abc123def456 sh tools/build/build-appfs.sh
```

Replace the sample `BUILD_ID` with the actual source revision, for example `$(git rev-parse --short=12 HEAD)` for a clean checkout. Use 1–40 ASCII letters, digits, dots, plus signs or hyphens. The build writes the same `VERSION` line in the output directory and at the start of the application archive. For example, `parapet 26.12-SNAPSHOT g57 abc123def456 20261213T120000Z` identifies the series, generation, revision and UTC build time. The line fits in 128 bytes including its newline.

Choose a two-digit year and month (01–12) when a feature series starts. Keep the series through testing and maintenance, including after New Year. There is no monthly release schedule. See the [OpenWrt release archive](https://downloads.openwrt.org/releases/) for examples. Only Git tags use a leading `v`, such as `v26.12.0`.

| Example VER | Example GENERATION |
| --- | --- |
| 26.12-SNAPSHOT | 57, then 58 for a rebuild |
| 26.12.0-rc1 | 59 |
| 26.12.0-rc2 | 60 |
| 26.12.0 | 61 |
| 26.12.1 | 62, even if shipped in January |
| 27.03.0 | 63 |

Reserve a fresh generation from a single counter across branches before every build, including maintenance, candidates and repeated snapshots. Offline builders must coordinate reservations with the release maintainer. Supply it explicitly in `GENERATION` (1–4294967295). Never reuse a reservation. Save the identity, artifact checksums and base with each release. Output directories include the generation and the builder refuses to replace one. Never replace a published asset. Issue a new patch or candidate for corrections.

Only the generation in the signed header orders updates. It must increase and the base must match. An older label with a higher generation can therefore replace a later series. Check the intended upgrade path before installing.

The build checks all inputs, rebuilds services and media, runs native and ARM tests, builds Dropbear and exercises setup and the dashboard hook with stock BusyBox. Tests cover image inventory, signatures, simulated flash interruptions, health confirmation, fallback and offline reconstruction. No camera is contacted.

| Local output under `firmware/out/26.12-SNAPSHOT-g57/` | Purpose |
| --- | --- |
| `base.sqfs` | Original shared base. Preserve it together with the original `downloads/application.ota` for subsequent updates. |
| `initial.sqfs` | Assembled base with the initial application confirmed in slot A. Save its SHA-256 separately for recovery. |
| `slot` | ARM selector built with the signing public key. |
| `downloads/compatible.map` | Signed [reconstruction map](advanced-recovery.md#rebuild-a-missing-recovery-image-offline) that omits factory file contents. |
| `downloads/application.ota` | Signed application for this base. |
| `downloads/SHA256SUMS` and `downloads/SHA256SUMS.sig` | Checksums and Ed25519 signature for the two reduced files. |

Keep all build artifacts private. The base and assembled image contain factory files. The reduced files still require [third-party review](../THIRD_PARTY.md) before distribution. See the [device guides](devices/README.md).

### Build an application for an existing base

A compatible base plus a signed header for it identify the exact target. Save these **while an official application is running**, using your own authenticated SSH host with its host key already verified. The header contains the signed SHA-256 of the first 36 erase blocks, including padding. Keep the base private. Alternatively use the original base and its adjacent `downloads/application.ota` from your initial build.

```sh
umask 077
saved=$(mktemp -d)
mkdir "$saved/downloads"
ssh -T "$CAMERA" 'dd if=/dev/mtd5 bs=65536 count=36' > "$saved/base.sqfs"
ssh -T "$CAMERA" 'cat /tmp/slot-active' > "$saved/downloads/application.ota"
test "$(wc -c < "$saved/base.sqfs")" -eq 2359296
test "$(wc -c < "$saved/downloads/application.ota")" -eq 144
export PARAPET_BASE="$saved/base.sqfs"
export PARAPET_BASE_PUBLIC="$RELEASE_PUBLIC_PEM"
```

Obtain the Ed25519 release public PEM independently from the base distributor or your own original build. Compare the fingerprint with the one you saved at install. The dashboard prints SHA-256 of the raw 32-byte public key. If you already run a fork, use the saved signed header or an official `application.ota` targeting the same base. A public key supplied by an unverified download cannot establish trust.

For a fork, put only the upstream [Dropbear archive](../THIRD_PARTY.md) from the input table in `PARAPET_INPUTS`. The application-only build verifies the base before extracting its factory files, pins the archive, builds media and runs host and ARM service tests. The full factory-image integration suite runs separately on release builds. Use a generation higher than the current one. Leave room for subsequent updates.

```sh
export PARAPET_APP_ONLY=1
openssl genpkey -algorithm Ed25519 -out "$saved/owner.pem"
openssl pkey -in "$saved/owner.pem" -pubout -out "$saved/owner.pub"
openssl pkey -pubin -in "$saved/owner.pub" -outform DER | tail -c 32 | sha256sum
PARAPET_SIGNING_KEY="$saved/owner.pem" VER=26.12-SNAPSHOT GENERATION=58 BUILD_ID=def456abc123 sh tools/build/build-appfs.sh
```

Enroll only `owner.pub` under **Settings → Firmware → Firmware security**. Keep the signing key outside the checkout and back it up privately. For an explicitly unsigned build, omit the owner key entirely. This uses the same saved base, public PEM and Dropbear input. See [security implications](../SECURITY.md) before enabling it.

```sh
unset PARAPET_SIGNING_KEY
PARAPET_UNSIGNED=1 VER=26.12-SNAPSHOT GENERATION=59 BUILD_ID=def456abc123 sh tools/build/build-appfs.sh
```

The output is `firmware/out/26.12-SNAPSHOT-g59/application.ota`. Signing is the default. The packager requires either `--key` or `--unsigned` and separately verifies the release header with `--base-public`. For an official application, unset `PARAPET_APP_ONLY` and `PARAPET_UNSIGNED`, provide all four inputs and the release signing key, and retain the original base and public PEM settings. A new base always requires a signing key.

### Optional network test

After a successful image build the routed DHCP and DNS test can run in its own Linux namespaces. It requires permission to create user and network namespaces and virtual Ethernet pairs. Run the following block in a fresh shell with the same `PARAPET_INPUTS` set.

```sh
set -eu
pins=$PWD/boards/defender-go-2k/inputs.sha256
(cd "$PARAPET_INPUTS" && sha256sum -c "$pins")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unsquashfs -q -n -d "$tmp/rootfs" "$PARAPET_INPUTS/mtd3-rootfs.bin" bin sbin lib
PARAPET_ROOTFS="$tmp/rootfs" sh tests/integration/test_dhcp_route.sh
```

Hardware qualification and recovery rehearsals are separate from these offline tests.

## SSH updates

The optional [SSH client](../tools/update/ota_flash.py) requires matching local build outputs and an authenticated root connection with a verified host key. Check mode contacts the camera and stages files in RAM. Only the help command runs offline.

```sh
python3 tools/update/ota_flash.py --help
```
