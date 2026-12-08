#!/usr/bin/env python3
"""Check or repair the modulo-256 checksum of a Honda SH7058 application BIN."""

import argparse
import sys
from pathlib import Path


ROM_BASE = 0x8000
APPLICATION_SIZE = 0xF8000
FIXUP_OFFSET = 0x400
CALIBRATION_ID_OFFSETS = {
    b"37805-RRB-A140": 0x14044,
    b"37805-RGW-A960": 0x190E4,
    b"37805-RL5-A120": 0x17E18,
    b"37805-RZA-A570": 0x14D14,
}


def calculate_checksum(data: bytes | bytearray) -> int:
    return sum(data) & 0xFF


def identify_calibration(data: bytes | bytearray) -> str | None:
    if len(data) != APPLICATION_SIZE:
        return None
    for calibration_id, offset in CALIBRATION_ID_OFFSETS.items():
        if data.startswith(calibration_id, offset):
            return calibration_id.decode("ascii")
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="Path to the extracted application BIN.")
    parser.add_argument(
        "--addr",
        type=lambda value: int(value, 0),
        metavar="OFFSET",
        help="Explicit fix-up byte offset in the BIN, e.g. 0x400. "
             "Use only when the image is known to use a zero-sum byte checksum.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify without writing a file.")
    mode.add_argument(
        "-o", "--output", type=Path,
        help="Path for the new BIN. Defaults to appending .fixed to the input filename.",
    )
    args = parser.parse_args()

    try:
        data = bytearray(args.file.read_bytes())
    except OSError as exc:
        print(f"Error reading input: {exc}", file=sys.stderr)
        return 1

    offset = args.addr
    if offset is None:
        calibration = identify_calibration(data)
        if calibration is None:
            print("Error: Unrecognized application BIN. Supply a supported 0xF8000-byte "
                  "image or use --addr for a manually verified layout.", file=sys.stderr)
            return 1
        offset = FIXUP_OFFSET
        print(f"{calibration}: fix-up at BIN offset {offset:#06x} (ECU {ROM_BASE + offset:#06x}).")
    if not 0 <= offset < len(data):
        print(f"Error: BIN offset {offset:#x} is outside the input ({len(data):#x} bytes).",
              file=sys.stderr)
        return 1

    checksum = calculate_checksum(data)
    if args.check:
        print(f"Application checksum: {checksum:#04x} (expected 0x00).")
        return int(checksum != 0)

    if checksum:
        previous = data[offset]
        data[offset] = (previous - checksum) & 0xFF
        if calculate_checksum(data) != 0:
            print("Error: Repaired checksum is nonzero.", file=sys.stderr)
            return 1
        print(f"Repaired checksum {checksum:#04x} at BIN offset {offset:#x}: "
              f"{previous:#04x} -> {data[offset]:#04x}.")
    else:
        print("Application checksum is already 0x00.")

    output_path = args.output or args.file.with_name(args.file.name + ".fixed")
    try:
        output = output_path.open("xb")
        try:
            with output:
                output.write(data)
        except OSError:
            output_path.unlink(missing_ok=True)
            raise
    except OSError as exc:
        print(f"Error writing output: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
