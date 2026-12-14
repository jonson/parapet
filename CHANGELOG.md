# Changelog

## Unreleased

- Adopted calendar firmware names such as `26.12-SNAPSHOT`, `26.12.0-rc1` and `26.12.0`. The dashboard shows the installed release and build. The upload preview shows the release when the browser can read it. Compatible two-slot cameras keep their existing base, trust policy and generation ordering.

- Removed Nearby cameras. Cameras no longer look for one another or advertise their firmware version via `_parapet-cam._tcp`. The camera’s `.local` address and standard HTTP and RTSP announcements still work.

- New two-slot bases support owner signing keys and an optional unsigned application format. Authenticated dashboard changes take effect immediately. See [building](docs/building.md) and [advanced recovery](docs/advanced-recovery.md).

- Long stream addresses stay on one line with an ellipsis. Copy keeps the full URL and the button stays the same width while showing “Copied!”.
- Dedicated RTSP passwords may be as short as one character. Camera password requirements are unchanged.
- The signed-in Streams page now includes the dedicated login in both displayed and copied RTSP addresses. Manage the login in Settings.
- Separated RTSP playback, idle connections and pending logins on the dashboard. Failed logins now release their slots promptly, and local health checks still work when all eight connections are in use.

- Removed support for pre-Parapet profiles and update packages.
- RTSP now defaults to the `parapet` realm. Older profiles without a recorded realm may need [new stream credentials](docs/configuration.md).
- Synced the v47 application layout with a shared factory base, Ed25519-signed updates and two application slots. A failed trial falls back to the previous confirmed application.
- Added local assembly from 24 pinned factory files, offline recovery, and ARM tests for interrupted updates, signature checks and rollback. The public source build has been tested offline only.
- Licensed original code and documentation under GPL-3.0-only.
- Included six Defender GO 2K media headers and documented their [provenance](docs/reverse-engineering.md). The media build now runs without factory partitions or an external header directory.
- Organized the v44 firmware sources into services, shared headers, media, board support and application scripts.
- Added standalone host and ARM test commands, synthetic profiles and explicit, checksum-pinned inputs for offline image builds.
- Moved dashboard branding into shared assets and replaced network examples with documentation addresses.

## v44 firmware baseline

The Inspector dashboard separates Live, Streams, Settings and Status. The firmware supports two H.264 streams, JPEG snapshots, local setup, day/night switching, on-screen text, SSH management and browser updates.
