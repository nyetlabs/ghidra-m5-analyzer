# M5.9.2 Ghidra toolkit

Static analysis for Bosch Motronic M5.9.2 flash on the 80C196 (MCS-96).
The processor module is the one shipped with Ghidra. The class name is
87C196. M3.82 loads the same way. This is not an ME7 image and the ME7
loader will not accept it.

The map of bank 0, the checksum, and the two reference images are in
[docs/m5-memory-map.md](docs/m5-memory-map.md). Headless scripts are listed
in [docs/scripts.md](docs/scripts.md).

## Checkouts next to this repo

Commands resolve a few paths from the parent of this repo. With the repo
at `~/src/ghidra-m5-analyzer`, those directories are under `~/src/`.
Build, `m5probe`, and `m5ghidra` run on an image you already have.

The checksum test uses the two reference images published in
[ghidra-me7-analyzer](https://github.com/nyetlabs/ghidra-me7-analyzer)
`example-corpus/images/8D0907558/`. That repo is the C166 toolkit this
extension follows. Clone it beside this one:

```bash
git clone https://github.com/nyetlabs/ghidra-me7-analyzer.git ../ghidra-me7-analyzer
```

Map definitions (`defs/*.json`) are in the private
[ecu-corpus](https://github.com/nyetlabs/ecu-corpus). The GitHub page is
visible only with access. After access is granted:

```bash
gh auth login
gh repo clone nyetlabs/ecu-corpus ../ecu-corpus
```

`ECU_CORPUS` overrides that checkout, including an already-populated
`../me7-logger/ecu-corpus`. Cloning me7-logger does not grant the files.
Its ecu-corpus submodule is the same private repo. `m5labels` takes the
definition and image paths you pass, so any definition file and any image
work without either checkout.

`m5ghidra` stores its Ghidra project at `../ghidra-projects/M592` and
creates that directory on the first import. Decompiled `.c` files go in
`../ghidra-projects/` too. That directory is local and has no GitHub repo.
`M5_PROJECT` overrides the project path.

These checkouts are for reading next to this tree:

- [me7-logger](https://github.com/nyetlabs/me7-logger) at `../me7-logger`.
  Its ecu-corpus submodule is the private corpus.
- [NefMotoOpenSource](https://github.com/NefMoto/NefMotoOpenSource/blob/master/docs/M5.9.2.md)
  documents pin 43, KWP, and the byte sum `m5probe` checks. Checkout:
  `../NefMotoOpenSource`.

## What is in the tree

- `ghidra-extension/` is the Ghidra extension: the `M5.9.2` loader, the
  `M5 Layout` analyzer, and Tools > M5.
- `ghidra-extension/ghidra_scripts/` are headless scripts. They run from
  that directory, so import works before the extension is installed.
- `tools/m5tools/` is the Python package: checksum, label TSV, and the
  headless driver.
- `patterns/m5-core.yaml` is the byte pattern the analyzer searches for.
  Today that is one hit, the compare that ends the `0x1F00` checksum hole.
- `m5ghidra.py` and `m5labels.py` at the repo root call the package without
  an install step. There is no root wrapper for the checksum probe.

## Setup

JDK 21 with Ghidra 12.1, or JDK 25 with Ghidra 12.2. Python 3.11 or newer.

```bash
echo "GHIDRA_INSTALL_DIR=/path/to/ghidra" >> ~/.gradle/gradle.properties
make
```

`make` runs the Python tests and writes
`ghidra-extension/dist/M5Ghidra-<version>-ghidra_<ghidra>.zip`. Install that
zip with File > Install Extensions, then restart Ghidra. `make help` lists
the targets. To build against a downloaded Ghidra instead of one you already
have:

```bash
make GHIDRA_INSTALL_DIR=download GHIDRA_VERSION=12.2 extension
```

The version string comes from `git describe`. A `vX.Y.Z` tag becomes
`X.Y.Z`. Later commits add `-N-gHASH`. A dirty tree adds `-dirty`.

`make` also creates `tools/m5tools/.venv` and installs three commands into
it: `m5probe`, `m5labels`, and `m5ghidra`. Prefix them with
`tools/m5tools/.venv/bin/`, or activate the venv. The root wrappers do not
need the venv:

```bash
tools/m5tools/.venv/bin/m5probe image.bin
./m5labels.py defs.json image.bin labels.tsv
./m5ghidra.py init image.bin
```

## Check a file

`m5probe` does not use Ghidra. It prints the ident string, the computed
byte sum against the word stored at `0xBF00`, where the `0x1F00` hole
ends, the little-endian word at `0x2080`, and the chip configuration byte.

## Import

The CPU address space is 16 bits. External flash is 128KB or 256KB, so it
is split into 64KB banks. One Ghidra program is one bank.

Bank 0 is the one described in the memory map. File offset equals the CPU
address inside that bank. Bytes `0x000`-`0x1FF` are the on-chip register
file (they read as `0xFF` in a dump) and are not loaded. File offset
`bank * 64KB + 0x200` is placed at CPU `0x200`.

```bash
./m5ghidra.py init image.bin            # bank 0, then seed the vectors
./m5ghidra.py init image.bin --bank 2   # upper window, no vector seed
```

`init` always uses Ghidra's BinaryLoader, so it works before this extension
is installed. With the extension installed you can instead import from the
GUI. The loader's display name is `M5.9.2`. Headless selects it with
`-loader M5Loader` (the class name). `-loader M5.9.2` is rejected.
`-loader-Bank 0` is the low bank.

After import, auto-analysis runs. If the extension is installed, `M5 Layout`
labels the low bank and searches for needles. `init` of bank 0 also runs
`M5Seed.java` after that analysis. The seed has to be a post-script: if it
runs first, auto-analysis types the startup opcode at `0x2080` as a pointer
and the disassembly does not stick.

## Look at the program

`./m5ghidra.py run` is read-only unless you pass `--write`. A script that
disassembles or creates functions needs `--write`, and that saves into the
project.

```bash
./m5ghidra.py run 8D0907558M-D01 M5Decomp.java 0x2080
./m5ghidra.py run --write 8D0907558M-D01 M5Export.java labels.tsv /path/to/c
```

The program argument is the imported file name. Bank 0 keeps the image
stem (`8D0907558M-D01`). Another bank is imported as
`<stem>-bank<N>`. Script names resolve from `ghidra-extension/ghidra_scripts`.

Decompiled `.c` files belong in `../ghidra-projects/`.

Environment:

- `GHIDRA_INSTALL_DIR` if Ghidra is not under `/usr/local` or `$HOME`.
- `M5_PROJECT` if the Ghidra project is not `../ghidra-projects/M592`.
  Opening that project with Ghidra 12.2 upgrades its databases in place.
  Ghidra 12.1 cannot open them afterward.

## What analysis does

On a low bank (the ident block at CPU `0xBF06` contains `M5.9` or `M3.8`;
`8D0907558E` stores `M3.82` there):

- Labels each 80C196KB vector word and disassembles its target when that
  target is in flash and is not the erased value `0xFFFF`.
- Disassembles startup at `0x2080` as `VECTOR_Reset`. The word there is the
  first instruction (`LD SP,#0x500`), not an address to follow.
- Labels the chip configuration byte, the big-endian checksum word, the
  erased `0x400` hole, and the ident string.

On every MCS-96 program, including upper banks, it labels hits from
`patterns/m5-core.yaml`. `csum_hole_end` is a compare in the middle of a
function, so the analyzer labels it and does not create a function there.

Tools > M5 in the GUI:

- Show Layout prints the same summary as the analyzer's report.
- Seed Vectors repeats the low-bank labeling. Use this one. `M5Seed.java`
  is the headless equivalent and does not label the checksum, the hole, or
  the ident.
- Import Labels reads a TSV from `m5labels`.
- Start Agent Bridge serves a read-only view of the open program on
  `127.0.0.1` and writes `m5-bridge.json` (port and token) next to the
  project. See [docs/scripts.md](docs/scripts.md).

## Labels

`m5labels` reads a definition (`objects[]` with address, size, and axes)
and an image, and writes a TSV. Any definition file and any image work.
Columns are `addr`, `name`, `size`, `width`, `comment`. Width 0 is an
ASCII string, 1 a byte, and 2 a little-endian word. Vector slots and the
chip configuration byte are included. Map rows come from the definition.
The private corpus stores definitions under `defs/`.

```bash
corpus="${ECU_CORPUS:-../ecu-corpus}"
./m5labels.py "$corpus/defs/8D0907558M-D01.json" \
  ../ghidra-me7-analyzer/example-corpus/images/8D0907558/8D0907558M-D01.bin \
  labels.tsv
./m5ghidra.py run --write 8D0907558M-D01 M5Export.java labels.tsv \
  ../ghidra-projects
```

`M5Export` applies that TSV, names interrupt handlers from the vector words
in the loaded image, and writes one `.c` file per function.
