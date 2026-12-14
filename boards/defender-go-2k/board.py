"""Compatibility pins for the tested Defender GO 2K board."""
import hashlib

PART_SIZE = 0x480000                                   # mtd5 appfs, 4608 KiB
STOCK_KERNEL_MD5 = '3f8b71dccc5db57f650c9d9a5760c44c'   # mtd4
STOCK_ROOTFS_MD5 = '3d75ed5f34b719401cf3ad6e30c8848f'   # mtd3
STOCK_APPFS_MD5 = 'feb27ac3c13431af922b199036424dd9'    # mtd5 (the only image a default package replaces)
MTDPARTS = 'spi0.0:64k(bootstrap),192k(uboot),64k(uboot-env),896k(rootfs),2M(kernel),4608k(appfs),320k(rom),8M@0(all)'
PROC_MTD = '''dev:    size   erasesize  name
mtd0: 00010000 00010000 "bootstrap"
mtd1: 00030000 00010000 "uboot"
mtd2: 00010000 00010000 "uboot-env"
mtd3: 000e0000 00010000 "rootfs"
mtd4: 00200000 00010000 "kernel"
mtd5: 00480000 00010000 "appfs"
mtd6: 00050000 00010000 "rom"
mtd7: 00800000 00010000 "all"
'''


def md5(b):
    return hashlib.md5(b).hexdigest()


def part_md5(image):
    """MD5 of the partition after the install: the image, then erased flash (0xff)."""
    if len(image) > PART_SIZE:
        raise SystemExit(f'image is {len(image)} bytes, larger than the app partition ({PART_SIZE})')
    return md5(image + b'\xff' * (PART_SIZE - len(image)))
