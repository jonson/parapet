# Defender GO 2K `IP3MCB1A`

[Install](defender-go-2k.md) · [Update](defender-go-2k-update.md) · [Restore](defender-go-2k-restore.md) · [Downloads](defender-go-2k-downloads.md) · **Hardware**

## Compatibility

Match the model number and check the [tested stock firmware versions](defender-go-2k.md#check-compatibility) before installing.

The [camera diagram on page 6](https://cdn.shopify.com/s/files/1/0276/7831/0503/files/QSG_Defender-GO_ENG-FR_REV05_07-31-2025_WEB.pdf?v=1755803687#page=6) shows the card slot, reset button and blue light.

Parapet supports H.264 video and JPEG snapshots. Audio, PTZ, ONVIF and on-camera detection are unsupported.

## Board details

Mainboard `TN-KPJ-300W-V2_0` and light board `JY-K03-A3`. The electronics use a Fullhan FH8626V200 (ARMv7 Cortex-A7), SmartSens SC3336P, SV6555 USB Wi-Fi and GD25Q64 8 MiB SPI NOR.

Parapet replaces the camera application and keeps the factory kernel and drivers.

| MTD | Role | Size (KiB) |
| --- | --- | ---: |
| 0 | Bootstrap | 64 |
| 1 | U-Boot | 192 |
| 2 | Boot environment | 64 |
| 3 | Root filesystem | 896 |
| 4 | Kernel | 2048 |
| 5 | Shared base mounted at `/ipc` and two application slots | 4608 |
| 6 | Persistent JFFS2, mounted at `/rom` | 320 |

MTD7 spans the entire chip. The firmware writer accepts only the application partition. Ordinary configuration changes write the separate persistent volume. The [board definitions](../../boards/defender-go-2k/board.py) specify the expected partition map and compatibility digests. The [input list](../../boards/defender-go-2k/inputs.sha256) pins the 37.1.71 factory files used to build Parapet. The [media checksums](../../boards/defender-go-2k/media.sha256) identify the matching [board tables](../reverse-engineering.md). Stop on any mismatch. Identical flash capacity does not imply driver compatibility.

## Imaging and light control

GPIO4 drives the IR-cut filter, GPIO39 the IR illuminator and GPIO27 the white lamp. The lamp is active low. The application keeps white and IR illumination mutually exclusive. GPIO29 drives the blue status light. GPIO44 is the active-low reset input. Day/night decisions use image statistics and exposure, so covering the lens can affect the mode. Do not rely on a runtime reset-button gesture for recovery.
