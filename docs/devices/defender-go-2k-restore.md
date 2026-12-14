# Defender GO 2K `IP3MCB1A`

[Install](defender-go-2k.md) · [Update](defender-go-2k-update.md) · **Restore** · [Downloads](defender-go-2k-downloads.md) · [Hardware](defender-go-2k-hardware.md)

## Restore stock firmware

Extract the [Restore to Stock ZIP](defender-go-2k-downloads.md#restore-to-stock). On this camera’s original backup card, **replace `upg.bin.enc` at the card root** with the file from the ZIP. Leave the backup folders untouched.

**Experimental.** Restore erases Parapet settings. Keep the camera blocked from the internet.

1. Verify the file against the checksum inside the ZIP. Move any old `parapet-install/result.txt` off the card.
2. With power off, insert the card. Hold [reset](../assets/defender-go-2k-reset.jpg) while powering on and through startup. There’s no release flash.
3. Wait for the blue light to go off, then stay on. **Timing and lights are unverified.** If unsure, keep power connected.
4. Once finished, unplug and remove the card. Check `parapet-install/result.txt` against the latest restore in `log.txt`. Only boot without the card after **`OK` or `ALREADY`**.

<details markdown="1">
<summary>Using a spare card or a backup from your computer?</summary>

Copy the original `parapet-install/backup-N/` folder to a blank FAT32 card. Keep the folder number, all seven `.bin` files and `MD5SUMS`. Leave 9 MB free for a new backup.

For example, the card root should contain both `upg.bin.enc` and `parapet-install/`, with `backup-1/` inside `parapet-install/`. Keep a private copy on your computer.

</details>

<details markdown="1">
<summary>Check the restore file on the card</summary>

Open the restore package’s `upg.bin.enc.md5` in a text editor. Compare its first 32 characters with the value from your card.

- **Windows** — Open the card in File Explorer, type `powershell` in the address bar and press Enter. Run `Get-FileHash upg.bin.enc -Algorithm MD5`.
- **macOS** — In Terminal, type `md5` and a space, drag the file from the card into Terminal and press Return.
- **Linux** — Run `md5sum upg.bin.enc` from the card’s top directory.

</details>

<details markdown="1">
<summary>Which backup contains Defender firmware?</summary>

Open `MD5SUMS` in the original backup folder and find the line for `mtd5-appfs.bin`. These values identify the two known Defender versions.

- **37.1.71** — `feb27ac3c13431af922b199036424dd9`
- **37.1.81** — `2e301533247f5a21a52122b003930e2f`

This identifies the software version only. Cameras can share a version. Use your own camera’s original backup. For other versions, restore also needs the fingerprint saved on the camera during installation.

The restore program checks all seven files and matches the backup to the camera before writing. A later backup may contain Parapet. Keep all copies on your computer and put only the original on the restore card.

</details>

<details markdown="1">
<summary>Reset timing and lights</summary>

The restore program checks reset again just before turning the blue light off. You can release it after that check. The installer’s 12-second rule doesn’t apply.

The light should come back on after a successful restore. A steady light at startup or elapsed time alone cannot confirm completion. The camera waits for you to unplug it.

</details>

<details markdown="1">
<summary>What if the restore didn’t finish?</summary>

- **`REFUSED` or `FAILED`** — Read the reason in the log before retrying. Keep the original backup intact.
- **`INCOMPLETE`** — The Defender application is back. A retry with the same card can finish removing Parapet settings.
- **`CHECK-FAILED` or `ROLLBACK-FAILED`** — Keep the camera off and the card intact for investigation.
- **`RUNNING`, missing or conflicting results** — The outcome is unknown. Keep the camera off and preserve the card and logs.

</details>
