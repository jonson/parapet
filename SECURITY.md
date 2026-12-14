# Reporting security problems

Use the repository's private vulnerability reporting form if enabled. If no private channel is available, ask the maintainer for a secure contact method without posting technical details. Do not send credentials, real camera images, backups, device identifiers or raw network captures.

Include the affected source version and board revision, impact, prerequisites and a minimal reproduction using synthetic data. Report only behavior on systems you own or are authorized to test. There is no guaranteed support window during experimental development.

Keep cameras on isolated trusted networks. Provisioning uses an open access point. HTTP and RTSP lack transport encryption. Nearby observers may see credentials during setup. Use a private location and isolate the setup network.

Two-slot systems verify signed application updates against the Ed25519 public key embedded in their shared base. The base itself must come from a trusted build. This protection does not extend to the bootloader, kernel, root filesystem or persistent settings. An attacker with root access or physical write access can change flash. Legacy whole-partition packages have integrity checks only.

Keep the private signing key offline and outside the repository. Save an independently trusted copy of the public key. A lost or compromised key requires a separately trusted replacement of the base. An application update cannot rotate that key.

## Firmware security

The default accepts the built-in release signer only. On a compatible base, sign in and open **Settings → Firmware → Firmware security**. Add up to four distinct Ed25519 public keys (each a single public PEM with a unique label). Compare the displayed SHA-256 fingerprint with your own copy before approving. The keys grant firmware trust independently of SSH access. The built-in key cannot be removed here.

**Allow unsigned firmware** defaults to off and works independently of extra keys. Anyone can package modified code and compute matching hashes. Installed code runs with full camera privileges. While the option is on, only packages explicitly marked unsigned qualify for the exception. A broken signature or unknown signer is always rejected. Enroll the correct signer or deliberately [build an unsigned application](docs/building.md). The preview reports the package's claimed type. The camera decides whether to accept it.

Trust changes take effect immediately when saved in the authenticated dashboard. Anyone with administrative dashboard access can authorize new signing keys or unsigned applications remotely. Protect your login and session and restrict dashboard access to a trusted network. Root, modified firmware, a compromised dashboard connection or direct flash access can defeat these protections. The record checksum detects damage and provides no authentication against root. Re-enabling verification cannot undo modifications or recover disclosed secrets. See [advanced recovery](docs/advanced-recovery.md).
