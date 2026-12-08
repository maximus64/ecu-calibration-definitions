# Honda ECU Calibration Definitions

Calibration definitions and firmware tools for Honda ECUs. Supply your own matching stock RWD. Run the commands below from the `Honda/` directory with Python 3.10 or later. [Repository disclaimer](../README.md#disclaimer)

## Available definitions

| Calibration ID | Application | Definition | Matching stock RWD |
| --- | --- | --- | --- |
| `37805-RRB-A140` | 2007-2009 Civic Si coupe and sedan, 2.0 L K20Z3, 6-speed manual. | [XDF](37805-RRB-A140.xdf) | `37805-RRB-A140-M1.rwd` |
| `37805-RGW-A960` | 2008 Odyssey EX-L and Touring. | [XDF](37805-RGW-A960.xdf) | `37805-RGW-A960-M1.rwd` |
| `37805-RL5-A120` | 2009–2010 Acura TSX 2.4 L, 6-speed manual | [XDF](37805-RL5-A120.xdf) | `37805-RL5-A120-M1.RWD` |
| `37805-RZA-A570` | 2007–2009 CR-V 2WD, 2.4 L K24Z1, automatic | [XDF](37805-RZA-A570.xdf) | `37805-RZA-A570-M1.rwd` |

Choose the definition that matches the calibration ID in your firmware image. For an RWD update, check the file's compatible calibration IDs using [the RWD inspection command](#inspect-an-rwd).

## Stock RWD SHA-256 hashes

```text
13d3dafd76a682a93830330a81302a403311c0c368bad9477b2f02f1f741bd7f  37805-RRB-A140-M1.rwd
e6e2a558c75a8e0624e5378222b8c5f1110e82c0b35d554c0d46ba4bc5f1f317  37805-RGW-A960-M1.rwd
04862662915e68eb6efc2274ac0923af5e96c8d71803ffbcdccb634821eebf5b  37805-RL5-A120-M1.RWD
595ec9a9eaff3e149d486607ad659b2c26e7a3822b1f5ee558150c36f4c0b3ed  37805-RZA-A570-M1.rwd
```

## Extract and rebuild an RWD

For a stock RWD in Honda's `0x5a` CAN format, place a copy named `firmware.rwd` in `Honda/`. Extraction writes `firmware.bin` and `firmware.meta.json` alongside it, overwriting either file if it already exists. [RWD tool](tools/rwd_tool.py)

```sh
python3 tools/rwd_tool.py extract firmware.rwd
```

In TunerPro, select the XDF for the calibration embedded in `firmware.bin` and open that BIN. Save any changes to a separate file, such as `edited.bin`.

To rebuild the stock RWD, use the extracted BIN and metadata.

```sh
python3 tools/rwd_tool.py build firmware.meta.json firmware.bin -o rebuilt.rwd
```

To package an edited BIN, repair its [application checksum](#application-bin-checksum) and use the repaired file in place of `firmware.bin`. `build` recalculates the RWD container checksum and calibration verification number (CVN). It requires metadata with `"format": "honda-rwd-x5a"`.

### Inspect an RWD

Use `info` to see the firmware address range, compatible calibration IDs, and CVN.

```sh
python3 tools/rwd_tool.py info firmware.rwd
```

## Application BIN checksum

`sh5078_checksum.py` checks and repairs the 8-bit additive checksum for supported calibrations. It identifies a `0xf8000`-byte application BIN by its embedded calibration ID. The expected sum is `0x00` modulo 256. Repair writes a new file and changes only the byte at BIN offset `0x400` (ECU address `0x8400`). [Checksum script](tools/sh5078_checksum.py)

```sh
python3 tools/sh5078_checksum.py --check firmware.bin
python3 tools/sh5078_checksum.py edited.bin -o edited.fixed.bin
python3 tools/sh5078_checksum.py --check edited.fixed.bin
```

`--check` exits with status 1 on a mismatch. Without `-o`, repair appends `.fixed` to the input filename. The output path must be new.

## Flash with OpenDIAG

Install OpenDIAG CLI and configure your J2534 adapter. [OpenDIAG CLI setup](https://github.com/maximus64/opendiag-cli#install-or-build)

The CLI catalog has CAN flashing profiles for the Odyssey (`honda/odyssey-rl3`) and 2WD CR-V (`honda/crv-re3`). The Civic Si XDF is available for BIN editing. The CLI catalog checked for this release has no Civic Si flashing profile.

Confirm the profile is available in your CLI with `opendiag vehicle list --make Honda`. Then run preflight with your profile ID and the compatible RWD.

```sh
opendiag --vehicle VEHICLE_ID flash firmware.rwd --dry-run
```

If preflight passes, run the flash command and review the confirmation prompt.

```sh
opendiag --vehicle VEHICLE_ID flash firmware.rwd
```
