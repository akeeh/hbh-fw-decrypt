#!/usr/bin/env python3
#
# hbh-fw-decrypt
#
# Tool to decrypt Hasselblad H series firmware packages.
#
# Decryption function located and extracted from Phocus 3.5.7
# with Ghidra and manually wrote to working C code in 2024.
# C version improved and remade in Python with Claude Code in 2026
#
# Author: Aki Korhonen
# Date: 2024-07-12
#

import os
import sys
import struct
import argparse

MASK64 = (1 << 64) - 1
NEG_7FFFFFFF = (-0x7FFFFFFF) & MASK64  # 0xFFFFFFFF80000001 — signed constant cast to uint64


def _find_model(payload: bytearray) -> str:
    """Return the first null-terminated ASCII string >= 8 chars in the payload."""
    i = 0
    limit = min(512, len(payload))
    while i < limit:
        if 0x20 <= payload[i] < 0x7F:
            j = i
            while j < len(payload) and 0x20 <= payload[j] < 0x7F:
                j += 1
            if j < len(payload) and payload[j] == 0 and j - i >= 8:
                return payload[i:j].decode("ascii")
        i += 1
    return ""


def decrypt_firmware(input_path: str, output_path: str | None) -> None:
    print("[ hbh-fw-decrypt ]")
    print(f"FILE IN = {input_path}")
    if output_path:
        print(f"FILE OUT = {output_path}")

    try:
        with open(input_path, "rb") as f:
            data = bytearray(f.read())
    except OSError as e:
        print(f"Failed to open the file: {e}", file=sys.stderr)
        return

    file_length = len(data)

    if file_length == 0:
        print("File is empty.")
        return

    # Check magic: "VHAB" stored as little-endian uint32 = 0x42414856
    magic = struct.unpack_from("<I", data, 0)[0]

    if magic != 0x42414856:
        print("File does not start with VHAB magic.")
        return

    # Version: uint16 at offset 4; year: uint16 at offset 6; month: byte at offset 8
    version = struct.unpack_from("<H", data, 4)[0]
    year    = struct.unpack_from("<H", data, 6)[0]
    month   = data[8]
    print(f"Version = {version}")
    print(f"Year    = {year}")
    print(f"Month   = {month}")

    if version >= 8:
        print("Unsupported version (>= 8).")
        return

    if version > 3 and file_length > 0x0C:
        set1 = data[8]
        set2 = data[9]
        set3 = data[10]
        set4 = data[11]
        uVar19 = (set1 << 24) | (set2 << 16) | (set3 << 8) | set4

        print(f"Seed    = 0x{uVar19:08X}")

        decrypt_length = file_length - 0x0C

        # Decryption loop — in-place XOR from offset 12 onwards
        for i in range(decrypt_length):
            uVar19 = ((uVar19 & 0xFFFFFFFF) * 0x3B36AB7) & MASK64

            # Upper 64 bits of 128-bit product: SUB168(ZEXT816(0x200000005) * uVar19, 8)
            lVar12 = (0x200000005 * uVar19) >> 64

            # Barrett-style reduction mod (2^31 - 1)
            # C expression with C operator precedence (- and + bind tighter than >>):
            #   ((uVar19 - lVar12 >> 1) + lVar12 >> 0x1E)
            # = (((uVar19 - lVar12) >> 1) + lVar12) >> 30
            # Python needs explicit parens because >> has lower precedence than + here.
            step = ((((uVar19 - lVar12) & MASK64) >> 1) + lVar12) & MASK64
            uVar19 = (uVar19 + (step >> 0x1E) * NEG_7FFFFFFF) & MASK64

            data[12 + i] ^= uVar19 & 0xFF

        model = _find_model(data[12:])
        if model:
            print(f"Model   = {model}")

        if output_path:
            with open(output_path, "wb") as f:
                f.write(data[12:])
            print(f"Written: {output_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Decrypt Hasselblad H series firmware packages (.hbf)"
    )
    parser.add_argument("input", help="Input .hbf firmware file")
    parser.add_argument(
        "-o", "--output",
        help="Output file (default: <basename>_hbf_decrypted.bin)",
    )
    parser.add_argument(
        "-i", "--info",
        action="store_true",
        help="Print info only — decrypt in memory but do not write an output file",
    )
    args = parser.parse_args()

    input_path = args.input
    if args.info:
        output_path = None
    elif args.output:
        output_path = args.output
    else:
        base, ext = os.path.splitext(input_path)
        ext_clean = ext.lstrip(".")
        output_path = f"{base}_{ext_clean}_decrypted.bin"

    decrypt_firmware(input_path, output_path)


if __name__ == "__main__":
    main()
