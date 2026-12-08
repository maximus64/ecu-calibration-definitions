#!/usr/bin/env python3
"""Extract firmware from a Honda .rwd reflash file, and build one back up.

Handles the 0x5a ("Z") container, which is the CAN flashing format.

    rwd_tool.py info    firmware.rwd
    rwd_tool.py extract firmware.rwd                    -> .bin + .meta.json
    rwd_tool.py build   firmware.meta.json firmware.bin -o rebuilt.rwd

Extract splits the file into the firmware image and a readable description of
everything else needed to put it back together; build is the exact inverse.
Patch the .bin, rebuild, and the container fields and checksum come out correct.

Container layout:

    "Z" 0x0d 0x0a          file signature
    header 0               unknow
    header 1               image checksum, the ECU's calibration verification
                           number, readable over UDS as DID 0xf806
    header 2               CAN address offset (byte 0)
    header 3               calibration versions this image may replace
    header 4               security access key for each version, paired by index
    header 5               firmware encryption key (3 bytes)
    u32 big endian         firmware start address
    u32 big endian         firmware length
    bytes                  encrypted firmware
    u32 little endian      sum of every preceding byte

"""

import argparse
import gzip
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List

SIGNATURE = b"Z\r\n"
HEADER_COUNT = 6
CHECKSUM_LEN = 4
METADATA_FORMAT = "honda-rwd-x5a"

# what each header holds
H_UNKNOWN_0 = 0
H_IMAGE_CHECKSUM = 1
H_CAN_ADDRESS = 2
H_VERSIONS = 3
H_SECURITY_KEYS = 4
H_ENCRYPTION_KEY = 5


class RwdError(Exception):
    """Raised when a file does not match the expected .rwd layout."""


# --------------------------------------------------------------------------
# cipher
# --------------------------------------------------------------------------

def build_cipher(key):
    """Return (decrypt, encrypt) 256-byte tables for use with bytes.translate().

    The firmware is obscured with a byte substitution built from the three key
    bytes: plain = (((cipher ^ k2) - k0) + k1) & 0xFF

    XOR and addition mod 256 are both permutations of 0..255, so this mapping is
    reversible for every possible key.
    """
    k0, k1, k2 = key
    decrypt = bytes((((c ^ k2) - k0 + k1) & 0xFF) for c in range(256))

    encrypt = bytearray(256)
    for cipher_byte, plain_byte in enumerate(decrypt):
        encrypt[plain_byte] = cipher_byte
    return decrypt, bytes(encrypt)


# --------------------------------------------------------------------------
# model
# --------------------------------------------------------------------------

@dataclass
class Calibration:
    """A calibration version, with the security key needed to flash over it."""

    version: str            # e.g. "37805-RGW-A910"
    security_key: bytes
    nul_padding: int = 0    # trailing NULs in the stored field, kept for round trips

    @property
    def version_field(self):
        return self.version.encode("ascii") + b"\x00" * self.nul_padding


def calibration_verification_number(u16_sum, u16_xor):
    """The CVN the ECU reports for DID 0xf806.

    Honda ECU does not report the raw accumulators:
    it stores sum + xor and sum - xor as two 16 bit values.
    Verified on: 37805-RGW-A920
    """
    return ((((u16_sum + u16_xor) & 0xFFFF) << 16)
            | ((u16_sum - u16_xor) & 0xFFFF))


def image_digests(firmware):
    if len(firmware) % 2:
        raise RwdError("firmware length must be even to checksum it as halfwords")

    words = struct.unpack("!{}H".format(len(firmware) // 2), firmware)
    u16_xor = 0
    for word in words:
        u16_xor ^= word
    return sum(firmware) & 0xFF, sum(words) & 0xFFFF, u16_xor


@dataclass
class Rwd:
    """A parsed .rwd file: described container fields plus decrypted firmware."""

    ecu_address: int                # the 0x11 in 0x18DA11F1
    unknown_0: List[bytes]          # header 0, preserved verbatim
    calibrations: List[Calibration]
    encryption_key: bytes
    firmware_start: int
    firmware: bytes                 # decrypted, laid out starting at firmware_start

    @property
    def firmware_end(self):
        return self.firmware_start + len(self.firmware)

    @property
    def checksums(self):
        """(u16 sum, u16 xor) that the ECU accumulates over the image held now."""
        _, u16_sum, u16_xor = image_digests(self.firmware)
        return u16_sum, u16_xor

    @property
    def image_checksum(self):
        """The 32 bit CVN the ECU reports for DID 0xf806."""
        return calibration_verification_number(*self.checksums)

    def to_headers(self):
        return [
            self.unknown_0,
            [struct.pack("!I", self.image_checksum)],
            [bytes([self.ecu_address])],
            [c.version_field for c in self.calibrations],
            [c.security_key for c in self.calibrations],
            [self.encryption_key],
        ]


# --------------------------------------------------------------------------
# parsing
# --------------------------------------------------------------------------

class Reader:
    """Sequential reader that fails loudly instead of truncating silently."""

    def __init__(self, data):
        self._data = data
        self._pos = 0

    def take(self, count):
        end = self._pos + count
        if end > len(self._data):
            raise RwdError("file ended early: wanted {} bytes at offset {}".format(
                count, self._pos))
        chunk = self._data[self._pos:end]
        self._pos = end
        return chunk

    def u8(self):
        return self.take(1)[0]

    def u32_be(self):
        return struct.unpack("!I", self.take(4))[0]

    @property
    def remaining(self):
        return len(self._data) - self._pos

    def rest(self):
        return self.take(len(self._data) - self._pos)


def checked_reader(data):
    if len(data) < len(SIGNATURE) + CHECKSUM_LEN:
        raise RwdError("file is too small to be a .rwd")

    stored = struct.unpack("<L", data[-CHECKSUM_LEN:])[0]
    calculated = file_checksum(data[:-CHECKSUM_LEN])
    if stored != calculated:
        raise RwdError("file checksum mismatch: stored {:#x}, calculated {:#x}".format(
            stored, calculated))

    return Reader(data[:-CHECKSUM_LEN])


def parse(data):
    """Parse a whole .rwd file into an Rwd, verifying its trailing checksum."""
    reader = checked_reader(data)

    signature = reader.take(len(SIGNATURE))
    if signature != SIGNATURE:
        raise RwdError(
            "not a 0x5a CAN flashing .rwd (signature is {})".format(signature))

    headers = [read_header(reader) for _ in range(HEADER_COUNT)]

    firmware_start = reader.u32_be()
    declared_length = reader.u32_be()
    encrypted = reader.rest()
    # a short image flashed to an ECU would leave it unbootable, so refuse it here
    if len(encrypted) != declared_length:
        raise RwdError("firmware body is {:,} bytes but the header declares {:,}"
                       " - file is truncated or corrupt".format(
                           len(encrypted), declared_length))

    encryption_key = single_value(headers, H_ENCRYPTION_KEY, "encryption key", length=3)
    decrypt, _ = build_cipher(encryption_key)

    firmware = encrypted.translate(decrypt)

    stored_cvn, = struct.unpack(
        "!I", single_value(headers, H_IMAGE_CHECKSUM, "image checksum", length=4))
    _, u16_sum, u16_xor = image_digests(firmware)

    # header 1 is computable from the image alone, so it doubles as a check that
    # the image really is the plaintext the container describes
    computed_cvn = calibration_verification_number(u16_sum, u16_xor)
    if computed_cvn != stored_cvn:
        print("warning: header 1 holds {:#010x} but this image computes {:#010x}"
              .format(stored_cvn, computed_cvn), file=sys.stderr)

    return Rwd(
        ecu_address=single_value(headers, H_CAN_ADDRESS, "CAN address", length=1)[0],
        unknown_0=headers[H_UNKNOWN_0],
        calibrations=read_calibrations(headers),
        encryption_key=encryption_key,
        firmware_start=firmware_start,
        firmware=firmware,
    )


def read_header(reader):
    """A header is a value count, then each value as a length byte plus its bytes."""
    return [reader.take(reader.u8()) for _ in range(reader.u8())]


def single_value(headers, index, name, length):
    values = headers[index]
    if len(values) != 1 or len(values[0]) != length:
        raise RwdError("header {} ({}) should hold exactly one {} byte value,"
                       " found {}".format(index, name, length,
                                          [v.hex() for v in values]))
    return values[0]


def read_calibrations(headers):
    """Pair the version table with the security key table, which match by index."""
    versions = headers[H_VERSIONS]
    keys = headers[H_SECURITY_KEYS]
    if len(versions) != len(keys):
        raise RwdError("{} calibration versions but {} security keys"
                       " - the tables cannot be paired".format(len(versions), len(keys)))

    calibrations = []
    for field, key in zip(versions, keys):
        text = field.rstrip(b"\x00")
        try:
            version = text.decode("ascii")
        except UnicodeDecodeError:
            raise RwdError("calibration version {} is not ascii".format(field.hex()))
        calibrations.append(Calibration(version=version, security_key=key,
                                        nul_padding=len(field) - len(text)))
    return calibrations


# --------------------------------------------------------------------------
# serialising
# --------------------------------------------------------------------------

def serialize(rwd):
    """Build the complete .rwd byte stream, including a fresh file checksum."""
    body = bytearray(SIGNATURE)
    for values in rwd.to_headers():
        body += write_header(values)
    body += struct.pack("!II", rwd.firmware_start, len(rwd.firmware))

    _, encrypt = build_cipher(rwd.encryption_key)
    body += rwd.firmware.translate(encrypt)

    return bytes(body) + struct.pack("<L", file_checksum(body))


def write_header(values):
    if len(values) > 0xFF:
        raise RwdError("a header cannot hold more than 255 values")

    out = bytearray([len(values)])
    for value in values:
        if len(value) > 0xFF:
            raise RwdError("header value {} is longer than 255 bytes".format(value.hex()))
        out.append(len(value))
        out += value
    return bytes(out)


def file_checksum(body):
    """The trailing checksum is the 32 bit sum of every preceding byte."""
    return sum(body) & 0xFFFFFFFF


# --------------------------------------------------------------------------
# metadata sidecar
# --------------------------------------------------------------------------

def to_metadata(rwd):
    """Everything except the firmware image, in a form meant to be read and edited.

    Bytes whose meaning is known are named; the rest stay as hex so that they
    survive the round trip unchanged.
    """
    return {
        "format": METADATA_FORMAT,
        "ecu_address": "{:#010x}".format(rwd.ecu_address),
        "firmware_start": "{:#x}".format(rwd.firmware_start),
        "encryption_key": spaced_hex(rwd.encryption_key),
        "unknown_header_0": [spaced_hex(v) for v in rwd.unknown_0],
        "compatible_calibrations": [
            {
                "version": c.version,
                "security_key": spaced_hex(c.security_key),
                "nul_padding": c.nul_padding,
            }
            for c in rwd.calibrations
        ],
    }


def from_metadata(metadata, firmware):
    if metadata.get("format") != METADATA_FORMAT:
        raise RwdError("metadata is for format {!r}, expected {!r}".format(
            metadata.get("format"), METADATA_FORMAT))

    return Rwd(
        ecu_address=int(metadata["ecu_address"], 0) & 0xFF,
        unknown_0=[bytes.fromhex(v) for v in metadata["unknown_header_0"]],
        calibrations=[
            Calibration(version=c["version"],
                        security_key=bytes.fromhex(c["security_key"]),
                        nul_padding=c.get("nul_padding", 0))
            for c in metadata["compatible_calibrations"]
        ],
        encryption_key=bytes.fromhex(metadata["encryption_key"]),
        firmware_start=int(metadata["firmware_start"], 0),
        firmware=firmware,
    )


# --------------------------------------------------------------------------
# presentation
# --------------------------------------------------------------------------

def spaced_hex(data):
    return " ".join("{:02x}".format(b) for b in data)


def printable(data):
    text = data.decode("ascii", errors="replace")
    return text if all(0x20 <= b < 0x7F for b in data) else None


def describe(rwd):
    """A readable summary of the container, rather than a dump of raw fields."""
    u16_sum, u16_xor = rwd.checksums
    lines = [
        "Honda .rwd firmware container (0x5a, CAN flashing)",
        "",
        "  ECU address        {:#02x}".format(rwd.ecu_address),
        "  Firmware region    {:#08x} - {:#08x}   ({:,} bytes)".format(
            rwd.firmware_start, rwd.firmware_end, len(rwd.firmware)),
        "  Encryption key     {}".format(describe_key(rwd.encryption_key)),
        "  Image checksum     {:#010x}   (OBD2 CVN)".format(rwd.image_checksum),
        "                     from u16 sum {:#06x}, u16 xor {:#06x}"
        "  ->  sum+xor, sum-xor".format(u16_sum, u16_xor),
        "",
        "  Compatible calibration versions ({}):".format(len(rwd.calibrations)),
        "",
        "    {:<18} {}".format("version", "security access key"),
    ]
    for cal in rwd.calibrations:
        lines.append("    {:<18} {}".format(cal.version, spaced_hex(cal.security_key)))

    rendered = ", ".join(spaced_hex(v) for v in rwd.unknown_0) or "(empty)"
    lines += ["", "  Header of unconfirmed purpose:",
              "    header {}           {}   (preserved as-is)".format(
                  H_UNKNOWN_0, rendered)]

    return "\n".join(lines)


def describe_key(key):
    text = printable(key)
    return "{}   ({!r})".format(spaced_hex(key), text) if text else spaced_hex(key)


# --------------------------------------------------------------------------
# file helpers
# --------------------------------------------------------------------------

def read_bytes(path):
    """Read a file, transparently decompressing a .gz."""
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rb") as f:
        return f.read()


def write_bytes(path, data):
    path.write_bytes(data)
    print("wrote {} ({:,} bytes)".format(path, len(data)))


def strip_suffixes(path):
    """Strip the gzip and RWD extensions, preserving any dots in the name."""
    while path.suffix.lower() == ".gz":
        path = path.with_suffix("")
    return path.with_suffix("")


def check_firmware_is_plaintext(rwd):
    """A genuine image contains one of its own calibration versions.

    On extract this confirms the encryption key was right; on build it catches
    an image that is still encrypted, or simply the wrong file. Only a warning,
    since an edited image may omit the string.
    """
    if any(c.version.encode("ascii") in rwd.firmware for c in rwd.calibrations):
        return
    print("warning: none of the calibration version strings appear in the"
          " firmware image", file=sys.stderr)


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def cmd_info(args):
    rwd = parse(read_bytes(args.rwd_file))
    print(describe(rwd))
    check_firmware_is_plaintext(rwd)


def legacy_records(reader):
    fields = {}
    for _ in range(HEADER_COUNT):
        marker = reader.take(3)
        if marker[1:] != b"\r\n" or marker in fields:
            raise RwdError("invalid legacy header delimiter")
        values = []
        while True:
            value = bytearray()
            while not value.endswith(b"\r\n"):
                value.extend(reader.take(1))
            if value == marker:
                break
            values.append(bytes(value[:-2]))
        fields[marker] = values

    key_values = fields[b"&\r\n"]
    if len(key_values) != 1:
        raise RwdError("expected one legacy encryption key")
    key = bytes.fromhex(key_values[0].decode("ascii"))
    blocks = []
    while reader.remaining:
        address = int.from_bytes(reader.take(2), "big") << 4
        payload = reader.take(128)
        if blocks:
            start, previous = blocks[-1]
            end = start + len(previous)
            if address < end:
                raise RwdError("overlapping legacy records")
            if address == end:
                previous.extend(payload)
                continue
        blocks.append((address, bytearray(payload)))
    return fields[b"/\r\n"], key, blocks


def extraction_payload(data):
    reader = checked_reader(data)
    signature = reader.take(3)
    if signature == SIGNATURE:
        headers = [read_header(reader) for _ in range(HEADER_COUNT)]
        versions = [c.version.encode("ascii") for c in read_calibrations(headers)]
        key = single_value(headers, H_ENCRYPTION_KEY, "encryption key", length=3)
        blocks = []
        while reader.remaining:
            address = reader.u32_be()
            payload = reader.take(reader.u32_be())
            if not payload:
                raise RwdError("empty firmware region")
            blocks.append((address, payload))
    elif signature == b"1\r\n":
        versions, key, blocks = legacy_records(reader)
    else:
        raise RwdError("unknown RWD signature {!r}".format(signature))

    if not blocks or len(key) != 3:
        raise RwdError("missing firmware or invalid encryption key")
    encrypted = b"".join(block for _, block in blocks)
    k0, k1, k2 = key
    candidates = {
        "((x ^ k2) - k0) + k1": build_cipher(key)[0],
        "((x + k0) ^ k1) + k2": bytes((((x + k0) ^ k1) + k2) & 255 for x in range(256)),
        "((x + k0) ^ k1) ^ k2": bytes((((x + k0) ^ k1) ^ k2) & 255 for x in range(256)),
    }
    # The two XOR operands commute. Any of the three keys can be subtracted.
    for i, j, k in ((0, 1, 2), (1, 0, 2), (2, 0, 1)):
        other = key[j] ^ key[k]
        candidates[f"(x ^ k{j} ^ k{k}) - k{i}"] = bytes(
            ((x ^ other) - key[i]) & 255 for x in range(256))

    matches = {}
    for name, table in candidates.items():
        plain = encrypted.translate(table)
        if any(v and (v in plain or v in plain[::2] or v in plain[1::2]) for v in versions):
            matches.setdefault(table, (name, plain))
    standard = signature == SIGNATURE and len(blocks) == 1
    checksum_order = None
    if standard and build_cipher(key)[0] in matches:
        plain = matches[build_cipher(key)[0]][1]
        stored = int.from_bytes(single_value(headers, H_IMAGE_CHECKSUM, "image checksum", 4), "big")
        _, total, parity = image_digests(plain)
        if calibration_verification_number(total, parity) != stored:
            swapped = bytearray(len(plain))
            swapped[::2], swapped[1::2] = plain[1::2], plain[::2]
            _, total, parity = image_digests(swapped)
            if calibration_verification_number(total, parity) == stored:
                checksum_order = "little"
    if standard and checksum_order is None and (not matches or set(matches) == {build_cipher(key)[0]}):
        rwd = parse(data)
        print(describe(rwd))
        check_firmware_is_plaintext(rwd)
        return rwd.firmware, to_metadata(rwd)
    if len(matches) != 1:
        raise RwdError("could not uniquely identify the firmware decoder")
    name, plain = next(iter(matches.values()))
    offset = 0
    regions = []
    for address, payload in blocks:
        regions.append(dict(start=hex(address), offset=offset, length=len(payload)))
        offset += len(payload)
    metadata = dict(format="honda-rwd-extract", signature=signature.hex(),
                    decoder=name, encryption_key=key.hex(), regions=regions,
                    compatible_versions=[v.decode("ascii") for v in versions])
    if checksum_order:
        metadata["cvn_word_order"] = checksum_order
        metadata["stored_cvn"] = hex(stored)
    return plain, metadata


def cmd_extract(args):
    firmware, metadata = extraction_payload(read_bytes(args.rwd_file))
    stem = strip_suffixes(args.rwd_file)
    bin_path = args.bin or stem.with_name(stem.name + ".bin")
    meta_path = args.meta or stem.with_name(stem.name + ".meta.json")

    print("")
    write_bytes(bin_path, firmware)
    meta_path.write_text(json.dumps(metadata, indent=2) + "\n")
    print("wrote {}".format(meta_path))


def cmd_build(args):
    metadata = json.loads(args.meta_file.read_text())
    rwd = from_metadata(metadata, args.bin_file.read_bytes())
    print(describe(rwd))
    check_firmware_is_plaintext(rwd)

    print("")
    write_bytes(args.output, serialize(rwd))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)

    info = commands.add_parser("info", help="describe the container")
    info.add_argument("rwd_file", type=Path)
    info.set_defaults(func=cmd_info)

    extract = commands.add_parser("extract", help="write out the firmware and its metadata")
    extract.add_argument("rwd_file", type=Path)
    extract.add_argument("--bin", type=Path, help="firmware output path")
    extract.add_argument("--meta", type=Path, help="metadata output path")
    extract.set_defaults(func=cmd_extract)

    build = commands.add_parser("build", help="rebuild a .rwd from firmware and metadata")
    build.add_argument("meta_file", type=Path)
    build.add_argument("bin_file", type=Path)
    build.add_argument("-o", "--output", type=Path, required=True)
    build.set_defaults(func=cmd_build)

    args = parser.parse_args()
    try:
        args.func(args)
    except (RwdError, OSError, ValueError, KeyError) as err:
        sys.exit("error: {}".format(err))


if __name__ == "__main__":
    main()
