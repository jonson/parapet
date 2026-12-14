# Contributing

- [Build and run portable tests](docs/building.md) with simulated hardware and generated video.
- Check [supported devices](docs/devices/README.md) and their factory firmware requirements.
- Follow the [video pipeline and two-slot update process](docs/architecture.md).
- [Preview the documentation site](site/README.md).

## Sending changes

Contribute original code and documentation under [GNU GPL version 3](LICENSE) (`GPL-3.0-only`). Identify any third-party material, its source and its terms. For board data, explain what was measured, how the values were derived and how you checked them. See [the media provenance notes](docs/reverse-engineering.md).

Use [the portable suites](docs/building.md) for development. Keep changes small and include a synthetic regression case. Record the architecture, dependency versions, commands and actual outcomes. State clearly whether a result came from a host test, ARM emulation or hardware.

Use fabricated profiles, documentation addresses and generated video. Do not attach device images, keys, logs containing identifiers, camera footage, proprietary tables or extracted vendor files. Review screenshots for hostnames and location clues. Preserve the board checks and recovery safeguards. Explain provenance and license terms for new dependencies.

Read [SECURITY.md](SECURITY.md) before reporting a security problem.
