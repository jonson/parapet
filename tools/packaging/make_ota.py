#!/usr/bin/env python3
"""Install the trusted board checks for slot updates."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "boards/defender-go-2k"))
from board import (MTDPARTS, PART_SIZE, PROC_MTD, STOCK_KERNEL_MD5,
                               STOCK_ROOTFS_MD5)


def board_files():
    return {'proc-mtd': PROC_MTD.encode(),
            'board.conf': (f"KERNEL_MD5={STOCK_KERNEL_MD5}\nROOTFS_MD5={STOCK_ROOTFS_MD5}\n"
                           f"MTDPARTS='{MTDPARTS}'\n").encode()}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--board-dir', type=Path, required=True)
    args = ap.parse_args()
    for name, data in board_files().items():
        (args.board_dir / name).write_bytes(data)
