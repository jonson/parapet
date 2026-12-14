# Third-party notices

## Included source

- [jitterentropy-library](https://github.com/smuellerDD/jitterentropy-library), v3.7.0, commit `e783cf1c450bce4d72f95c9f9c84546a6094976a`. The user-space headers and source subset are unmodified. Parapet selects the BSD option. Retain the [copyright and license](firmware/third_party/jitterentropy/LICENSE), [BSD notice](firmware/third_party/jitterentropy/LICENSE.bsd) and [alternative GPLv2 text](firmware/third_party/jitterentropy/LICENSE.gplv2). The entropy collector requires compilation without optimization.
- The [OSD bitmap font](firmware/common/osd_font.h) contains printable ASCII glyphs from X11 misc-fixed 9x18B. The source font carries the notice “Public domain font. Share and enjoy.” The [generator](tools/build/gen-osd-font.py) retains the font attribution.

## External dependencies

The offline image recipe uses [Dropbear 2026.94](https://matt.ucc.asn.au/dropbear/releases/dropbear-2026.94.tar.bz2) with its bundled LibTomCrypt and LibTomMath. The source archive and binaries are external. The build applies [local options](firmware/third_party/dropbear/localoptions-pw.h) without patching upstream source. It selects the server and key generator, Ed25519 keys, optional password login, no forwarding and no SFTP. Review and retain the archive's LICENSE and component notices, including libtomcrypt/LICENSE and libtommath/LICENSE, for any redistribution.

The file-based SD assembler links the liblzma encoder from XZ Utils 5.8.1 (BSD Zero Clause License, 0BSD). The source archive is external.

Zig supplies the ARM cross compiler, musl, runtime support and the standard library Ed25519 verifier. The host uses OpenSSL for signing and verification. Check the toolchain's notices before distributing linked binaries. Chromium, FFmpeg, QEMU, OpenSSH, OpenSSL and SquashFS tools are host dependencies.

## Redistribution limits

The [board media headers](docs/reverse-engineering.md) contain observed hardware settings and driver records. Some values also occur in factory tuning data. The project license covers original contributions and grants no additional rights in third-party material. Review the provenance of those values before redistribution.

Vendor partitions, kernel modules, radio utilities, coprocessor firmware and raw traces are excluded. Their presence in a locally built image does not establish redistribution rights. Media driver interoperability and codec licensing require separate review. This project is independent of the hardware and software vendors. Product names identify compatible hardware.
