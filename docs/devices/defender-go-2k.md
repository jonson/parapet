# Defender GO 2K `IP3MCB1A`

**Install** · [Update](defender-go-2k-update.md) · [Restore](defender-go-2k-restore.md) · [Downloads](defender-go-2k-downloads.md) · [Hardware](defender-go-2k-hardware.md)

## Check compatibility

Check that your camera is model `IP3MCB1A`.

**Tested stock firmware versions**

- 37.1.71
- 37.1.81

## Prepare the card

> **The installer file must be named exactly `upg.bin.enc`.** If your browser saves it as `upg.bin (1).enc`, remove the space and `(1)` before copying it.

1. Download the [microSD installer](defender-go-2k-downloads.md#microsd-installer) to your computer.
2. Copy `upg.bin.enc` directly onto a blank FAT32 microSD card. Keep it outside any folders and leave at least 13 MB free.
3. **Optional.** Verify the checksum of the file on the card using the instructions below.
4. Safely eject the card from your computer.

<details markdown="1">
<summary>How to check the MD5 checksum (optional)</summary>

Download [`upg.bin.enc.md5`](defender-go-2k-downloads.md#microsd-installer) and open it in a text editor. Compare the value inside with the result for your card below. If they differ, download the installer again, copy it to the card and recheck before continuing.

- **Windows** — Open the card in File Explorer. Type `powershell` in the address bar and press Enter. Run `Get-FileHash upg.bin.enc -Algorithm MD5`.
- **macOS** — In Terminal, type `md5` followed by a space. Drag `upg.bin.enc` from the card into Terminal and press Return.
- **Linux** — Run `md5sum upg.bin.enc` in the card’s directory.

</details>

## Power on and release reset

[![With the RESET / TF flap open, the vertical microSD slot is on the left and the small white reset button is on the right.](../assets/defender-go-2k-reset.jpg)](../assets/defender-go-2k-reset.jpg)

1. **Leave the camera unplugged.** Open the side flap marked **RESET / TF** and insert the card into the slot on the left.
2. **Press and hold the small white reset button** on the right.
3. **Keep holding reset as you plug in the camera.** Watch the blue light beside the lens.
4. **Release reset as soon as the blue light flashes rapidly.** If it hasn’t flashed after 12 seconds, release reset anyway. Keep the camera plugged in.

### What the blue light means

- **Rapid flashes at startup** signal that it’s time to release reset.
- **Steady blue** means backup and installation are in progress. Keep the camera plugged in and the card in place.
- **Rapid flashes return** as the camera restarts.
- **Two short flashes followed by a pause** mean the [setup network](#connect-to-wi-fi) is ready.

**Four red corner lights flashing together, one second on and one second off, mean installation stopped.** This differs from the blue setup flashes and steady night lighting. Once the red pattern repeats, unplug the camera and remove the card. Keep every backup folder intact. Check the latest result and log as described below.

<details markdown="1" id="installation-troubleshooting">
<summary>Installation troubleshooting</summary>

If `Parapet-Setup-XXXX` appears in your Wi-Fi list, [continue setup](#connect-to-wi-fi). If you’ve already set up Wi-Fi, check your router’s device list for the camera.

The blue light can go out during installation. A lack of red flashes cannot confirm success. The factory updater might never start the installer. Keep power connected while the camera could still be writing or restoring data.

Once the installer has stopped, unplug before removing the card. Save a private copy of the entire `parapet-install/` folder, even after a refusal. Check `parapet-install/result.txt` and the latest run in `parapet-install/log.txt` if present. Card trouble can prevent a new result from being saved. Never share backups or factory images.

- **`OK` or `ALREADY`** — Parapet is installed. Leave the card out and reconnect power.
- **`REFUSED`** — The installer stopped before changing the firmware. Check the last entry in `parapet-install/log.txt` and verify the installer matches your model and factory version. If the version is unsupported, keep the backup and wait for a compatible installer.
- **`FAILED` or no new result** — Keep the card intact. Save a private copy of the entire `parapet-install/` folder before attempting [recovery](../advanced-recovery.md).

</details>

## Connect to Wi-Fi

1. Join `Parapet-Setup-XXXX` on your phone. It’s an open network, so set up in private. Stay connected if prompted about internet access.
2. If the setup page doesn’t open, browse to `http://192.168.4.1/`.
3. Select your 2.4 GHz WPA2-Personal network and enter its password. Set a camera name, camera password and time zone. [Phone setup screen](../assets/camera-setup.png)
4. Note the dashboard address under the camera name, for example `http://front-door.local/`. Tap **Save & Connect**.
5. Rejoin your Wi-Fi, open the dashboard address and sign in with the camera password.

If the camera can’t connect, the setup network returns within about two minutes. Rejoin it to retry.

## Keep the original backup

Once **Live** shows video, unplug the camera, remove the card and reconnect power. Keep the card and save a private copy of `parapet-install/`, including all numbered folders. [Restoring stock firmware](defender-go-2k-restore.md) requires this camera’s backup. For unrecognized stock versions, restore also requires the fingerprint the installer saves on the camera.
