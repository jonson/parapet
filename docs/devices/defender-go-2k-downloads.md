# Defender GO 2K `IP3MCB1A`

[Install](defender-go-2k.md) · [Update](defender-go-2k-update.md) · [Restore](defender-go-2k-restore.md) · **Downloads** · [Hardware](defender-go-2k-hardware.md)

## Latest release

**[26.12.0-rc1](https://github.com/jonson/parapet/releases/tag/v26.12.0-rc1) · Prerelease** · 2026-12-14 · Generation 61 · [Source `3fa1d7ad7ac6`](https://github.com/jonson/parapet/tree/3fa1d7ad7ac68ef207581d7c4e5a6b57eed31f40)

This release candidate has been tested offline. Keep your original camera backup and use stable power.

### microSD installer

For stock Defender **37.1.71** or **37.1.81**. [Installation guide](defender-go-2k.md)

[Download `upg.bin.enc`](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/upg.bin.enc) · [`upg.bin.enc.md5`](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/upg.bin.enc.md5)

### OTA update

For Parapet generations **52–60** on the **v52 two-slot base**. [Update guide](defender-go-2k-update.md)

[Download `application.ota`](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/application.ota) · [`SHA256SUMS`](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/SHA256SUMS)

### Restore to stock

Requires this camera’s original backup. Extract the ZIP and use the `upg.bin.enc` and checksum **inside it**. [Restore guide](defender-go-2k-restore.md)

[Download Restore to Stock 4 (ZIP)](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/parapet-go2k-restore-stock-4.zip)

<details markdown="1">
<summary>Verify downloads and check base compatibility</summary>

The [SHA-256 checksums](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/SHA256SUMS) cover the installer, OTA update, restore ZIP, public key and [notices](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/NOTICES.txt). The restore ZIP includes its own MD5 checksum for the card.

To verify the checksum list, download its [signature](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/SHA256SUMS.sig) and the [release public key](https://github.com/jonson/parapet/releases/download/v26.12.0-rc1/parapet-release-ed25519.pub). Confirm the key fingerprint against a trusted copy, then use OpenSSL 3.

```sh
openssl pkeyutl -verify -rawin -pubin -inkey parapet-release-ed25519.pub -in SHA256SUMS -sigfile SHA256SUMS.sig
```

- Release key SHA-256 (raw Ed25519) · `ed8cf332ecda8fec51b2c867d4e064019624f35d084604e2389cf0893374e145`
- v52 base SHA-256 · `2f97ceb1dae128b967c347bb9c43ebb02cd2d5161280a630331f032cd2035807`

</details>

## Previous releases

None yet.
