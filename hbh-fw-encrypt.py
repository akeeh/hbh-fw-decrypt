#!/usr/bin/env python3
#
# hbh-fw-encrypt
#
# Tool to encrypt Hasselblad H series firmware packages.
# Companion to hbh-fw-decrypt.
#
# The encryption algorithm is identical to decryption (XOR with PRNG stream),
# since XOR is its own inverse: encrypt(encrypt(x)) == x.
#
# Author: Aki Korhonen
#

import os
import sys
import struct
import random
import argparse

MASK64 = (1 << 64) - 1
NEG_7FFFFFFF = (-0x7FFFFFFF) & MASK64  # 0xFFFFFFFF80000001


def encrypt_firmware(
    input_path: str,
    output_path: str,
    seed: int,
    version: int,
    header_word_67: int,
) -> None:
    print("[ hbh-fw-encrypt ]")
    print(f"FILE IN  = {input_path}")
    print(f"FILE OUT = {output_path}")
    print(f"Seed     = 0x{seed:08X}")
    print(f"Version  = {version}")

    try:
        with open(input_path, "rb") as f:
            plaintext = bytearray(f.read())
    except OSError as e:
        print(f"Failed to open input file: {e}", file=sys.stderr)
        return

    payload_length = len(plaintext)
    print(f"Payload  = {payload_length} bytes")

    if payload_length == 0:
        print("Input file is empty.", file=sys.stderr)
        return

    # Decompose seed into header bytes 8–11 (big-endian byte order,
    # matching the decryptor's key derivation: set_comb = (b8<<24)|(b9<<16)|(b10<<8)|b11)
    set1 = (seed >> 24) & 0xFF
    set2 = (seed >> 16) & 0xFF
    set3 = (seed >> 8) & 0xFF
    set4 =  seed        & 0xFF

    # Build the 12-byte VHAB header:
    #   bytes 0–3  : magic "VHAB" (little-endian uint32 = 0x42414856)
    #   bytes 4–5  : version (uint16 LE)
    #   bytes 6–7  : reserved / padding (uint16 LE)
    #   bytes 8–11 : key seed (set1..set4)
    header = struct.pack("<IHH", 0x42414856, version, header_word_67)
    header += bytes([set1, set2, set3, set4])

    # Concatenate header + plaintext, then encrypt payload in-place (offset 12 onwards)
    data = bytearray(header) + bytearray(plaintext)
    uVar19 = seed

    for i in range(payload_length):
        uVar19 = ((uVar19 & 0xFFFFFFFF) * 0x3B36AB7) & MASK64

        lVar12 = (0x200000005 * uVar19) >> 64

        step = ((((uVar19 - lVar12) & MASK64) >> 1) + lVar12) & MASK64
        uVar19 = (uVar19 + (step >> 0x1E) * NEG_7FFFFFFF) & MASK64

        data[12 + i] ^= uVar19 & 0xFF

    with open(output_path, "wb") as f:
        f.write(data)

    print(f"Written  = {output_path} ({len(data)} bytes)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Encrypt Hasselblad H series firmware packages (.hbf)"
    )
    parser.add_argument("input", help="Input plaintext .bin file")
    parser.add_argument(
        "-o", "--output",
        help="Output .hbf file (default: <basename>.hbf)",
    )
    parser.add_argument(
        "--seed",
        type=lambda x: int(x, 0),
        default=None,
        metavar="HEX",
        help="32-bit key seed, e.g. 0xAABBCCDD (default: random)",
    )
    parser.add_argument(
        "--version",
        type=int,
        default=4,
        choices=[4, 5, 6, 7],
        help="Header version field, 4–7 (default: 4)",
    )
    parser.add_argument(
        "--header-word",
        type=lambda x: int(x, 0),
        default=0,
        metavar="HEX",
        help="Header bytes 6–7 as uint16 (default: 0x0000)",
    )
    args = parser.parse_args()

    seed = args.seed if args.seed is not None else random.randint(0, 0xFFFFFFFF)

    input_path = args.input
    if args.output:
        output_path = args.output
    else:
        base = os.path.splitext(input_path)[0]
        output_path = f"{base}.hbf"

    encrypt_firmware(input_path, output_path, seed, args.version, args.header_word)


if __name__ == "__main__":
    main()
