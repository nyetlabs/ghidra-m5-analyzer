# M5.9.2 Ghidra Toolkit

Static analysis for Bosch Motronic **M5.9.2** flash on the **80C196**
(MCS-96). This is the M5 companion to
[ghidra-me7-analyzer](../ghidra-me7-analyzer) (C166 ME7),
[me7-logger](../me7-logger) (definitions and the headless project), and
[NefMotoOpenSource](../NefMotoOpenSource) (KWP and the byte sum).

The CPU map, checksum, and the two reference images are in
`docs/m5-memory-map.md`. Needles are in `patterns/m5-core.yaml`.

- `ghidra-extension/`: the `M5.9.2` loader, the `M5 Layout` analyzer, the
  Tools > M5 plugin, and the headless scripts.
- `tools/m5tools/`: `m5probe`, `m5labels`, and `m5ghidra`. The same commands
  remain at the repo root as `m5ghidra.py` and `m5labels.py`.

## Setup

Needs JDK 21 with Ghidra 12.1, or JDK 25 with Ghidra 12.2, plus Python
3.11+. The processor is Ghidra's stock MCS-96 module. No C166 module is
required. CI installs the newest Python 3.15 patch with
`actions/setup-python` and upgrades pip when it creates the virtualenv.
`.github/dependabot.yml` opens weekly pull requests for the Actions, the
Gradle wrapper, and the `m5tools` version floors. The `3.15` line stays
until it is edited.

```bash
echo "GHIDRA_INSTALL_DIR=/path/to/ghidra" >> ~/.gradle/gradle.properties
make
```

`make` runs the Python tests and writes
`ghidra-extension/dist/M5Ghidra-<version>-ghidra_<ghidra>.zip`. Install that
zip with File > Install Extensions. `make help` lists the targets.
`make GHIDRA_INSTALL_DIR=download GHIDRA_VERSION=12.2 extension` builds
against a downloaded Ghidra 12.2. CI also builds 12.1.4.

The version comes from `git describe`. A `vX.Y.Z` tag becomes `X.Y.Z`. Later
commits add `-N-gHASH`, and a dirty tree adds `-dirty`.

## Import an image

The loader accepts a 128KB or 256KB file whose ident block at `0xBF06`
contains `M5.9` or `M3.8` (`8D0907558E` stores `M3.82` there). It maps one 64KB bank at CPU `0x200` and leaves out the
register file at `0x000`-`0x1FF`. The Bank option selects the window. Bank 0
holds the vectors and the ident. File offset `bank * 64KB + 0x200` is CPU
`0x200`.

Headless import does the same slice with BinaryLoader, so it works before the
extension is installed. With the extension installed, `-loader M5Loader`
selects this loader. Ghidra matches that flag to the class name. The GUI
name is `M5.9.2`, and `-loader M5.9.2` is rejected. `-loader-Bank 0` is the
low bank. Auto-analysis then runs `M5 Layout`.

```bash
m5ghidra init image.bin            # bank 0, seeds vectors
m5ghidra init image.bin --bank 2   # upper window, no vector seed
```

`m5ghidra run` is read-only unless `--write` is set:

- `m5ghidra run 8D0907558M-D01 M5Decomp.java 0x2080` decompiles that address.
- `M5Func.java`, `M5Bytes.java`, `M5Pat.java`, `M5Imm.java`, `M5Calls.java`,
  `M5At.java`, `M5Depth.java`, `M5Cover.java`, `M5Around.java`, `M5Needle.java`,
  `M5CsumFind.java`, `M5Mark.java`, `M5NameC.java`, and `M5Export.java` are
  the same headless scripts as before. Names resolve from
  `ghidra-extension/ghidra_scripts`.

Environment:

- `GHIDRA_INSTALL_DIR` if Ghidra is not under `/usr/local` or `$HOME`.
- `M5_PROJECT` if the Ghidra project is not `../ghidra-projects/M592`.
  Opening that project with Ghidra 12.2 upgrades its databases in place,
  and Ghidra 12.1 cannot open them afterward.

`m5probe image.bin` prints the ident, the byte sum against the word at
`0xBF00`, the hole end, the reset word, and the CCB. It does not need Ghidra.

## What analysis does

On a low bank (ident at CPU `0xBF06` contains `M5.9` or `M3.8`):

- Labels each 80C196KB vector word and disassembles its target when that
  target is in flash.
- Disassembles startup at `0x2080` as `VECTOR_Reset`. The word there is the
  first instruction, not an address to follow.
- Labels the chip configuration byte, the big-endian checksum word, the
  erased `0x400` hole, and the ident string.

On every MCS-96 program, including upper banks, it labels hits from
`patterns/m5-core.yaml`. `csum_hole_end` is the compare that ends the
`0x1F00` hole. It is a mid-function hit, so it is not turned into a function.

Tools > M5 in the GUI repeats the seed, shows the layout, and imports a
label TSV. Tools > M5 > Start Agent Bridge serves a read-only view of the
open program on `127.0.0.1` and writes `m5-bridge.json` next to the project.

## Labels

`m5labels defs.json image.bin labels.tsv` writes the TSV consumed by
`M5Export.java` and by Tools > M5 > Import Labels. Columns are `addr`,
`name`, `size`, `width`, `comment`. Width 0 is an ASCII string, 1 a byte,
and 2 a little-endian word. Vector slots and the CCB are included. Map rows
come from an ecu-corpus definition (`objects[]` with address, size, and axes).

```bash
m5ghidra run --write 8D0907558M-D01 M5Export.java labels.tsv /path/to/c
```

That applies the TSV, names the handlers, and writes one `.c` file per
function. Decompiled output belongs in `../ghidra-projects/`, not in this repo.

## References

- [NefMotoOpenSource M5.9.2](../NefMotoOpenSource/docs/M5.9.2.md): pin 43,
  KWP, and the byte sum this probe checks.
- [me7-logger](../me7-logger): ecu-corpus definitions (`defs/*.json`) and the
  images under `ecu-corpus/images/`.
- [ghidra-me7-analyzer](../ghidra-me7-analyzer): the C166 toolkit this
  extension follows. M5.9.2 is not an ME7 image and is not selected by the
  ME7 loader.
