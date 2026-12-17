# Headless scripts

Run one script against an imported program:

```bash
./m5ghidra.py run PROGRAM SCRIPT.java arguments...
./m5ghidra.py run --write PROGRAM SCRIPT.java arguments...
```

`run` opens the program read-only unless `--write` is set. Scripts that
only print still work read-only. Scripts that disassemble, create
functions, or rename need `--write`, and Ghidra saves those edits.

Addresses accept `2080` or `0x2080`. Names resolve from
`ghidra-extension/ghidra_scripts/`.

Two labeling paths stay separate on purpose. `M5Seed.java` and `M5Export.java`
repeat data that also lives in the extension (`M5Vectors`, `M5LabelImporter`)
so they still run when the extension is not installed. The Python test
checks the vector tables against each other.

## Import and export

- `M5Seed.java` runs from `m5ghidra init` on bank 0, after auto-analysis.
  Labels the vector words, the chip configuration byte, and startup at
  `0x2080`, then disassembles each handler whose vector target is in flash.
  No arguments. The GUI action Tools > M5 > Seed Vectors does this and also
  labels the checksum word, the `0x400` hole, and the ident.
- `M5Export.java` takes `labels.tsv` and an output directory. Applies the
  TSV, names handlers from the vector words in this image, and writes one
  `.c` file per function. Needs `--write`.
- `M5NameC.java` takes an output directory and one or more `addr=Name`
  pairs. Renames those functions, then writes C for each one plus the
  functions it calls, jumps to, or is called from. Needs `--write`.
- `M5Mark.java` takes `label ADDR NAME` or `plate ADDR comment words`.
  Creates a label, or sets the plate comment on the function that contains
  the address. Needs `--write`.

## Read what is already disassembled

These print to the `m5ghidra run` log. They do not need `--write` unless
`M5Decomp` or `M5Func` has to define a function that is not there yet.

- `M5Decomp.java ADDR...` decompiles the function containing each address
  and lists its callers.
- `M5Func.java ADDR...` prints up to 500 instructions of the function at
  each entry (address, bytes, mnemonic).
- `M5Bytes.java ADDR [length]` prints raw bytes. Length defaults to 16
  and is capped at 4096.
- `M5At.java ADDR...` prints the instruction and function that contain
  each address, and the calls inside that function.
- `M5Calls.java ADDR [depth]` prints the call tree from that entry.
  Depth defaults to 2. Code must already be disassembled.
- `M5Imm.java ADDR...` lists instructions whose operand is one of those
  values.
- `M5Pat.java PATTERN` searches the loaded bank. `??` or `XX` is a wildcard
  byte. A single nibble may be `X`. One line per hit, then a count.
- `M5Cover.java [seconds]` prints how much of the bank is code, then one
  status line per function decompile. No C is printed. The timeout defaults
  to 20 seconds.
- `M5Depth.java ADDR` prints, per call depth, how many new functions and
  instructions hang off that entry, plus calls with no constant target.

## Search helpers

These were used to find code by hand. They are safe to run, and they are
not part of import.

- `M5Needle.java ADDR [count]` prints a byte pattern for the next
  instructions (default 16, max 200). Opcode bytes stay fixed. Immediate
  and other operand-value bytes become wildcards. The output is a C array
  pair (`needle`, `mask`), which is the shape me7sum uses. With `--write`,
  an undefined address is disassembled first.
- `M5CsumFind.java [ADDR...]` walks from `0x2080`, or from the addresses
  you pass, and prints instructions that use a large immediate. It then
  decompiles up to 8 functions. This is a search, not the byte-sum check.
  The byte sum is `m5probe`. The script disassembles as it walks, so pass
  `--write`.

## Repair

`M5Around.java ADDR...` rebuilds a function around an instruction Ghidra
split or left undefined. It deletes functions it disagrees with, then
defines the function, its callees, and up to 8 callers. `local ADDR...`
keeps far jumps as edges instead of pulling them into the body. Pass
`--write`. Do not run it over a program whose function bounds you want
to keep.

## Bridge

`M5BridgeScript.java` has no arguments. Tools > M5 > Start Agent Bridge
starts it, or run it headless. It serves the open program on
`127.0.0.1` at an ephemeral port and writes `m5-bridge.json` next to the
Ghidra project:

```json
{"port": 12345, "token": "..."}
```

Send the token as `X-Token` or `?token=`. The process is read-only.
Running the script again replaces the previous server. Headless mode
serves until `GET /stop`.

Paths: `/program`, `/location`, `/blocks`, `/bytes?addr&len`,
`/listing?addr&count`, `/function?addr`, `/decompile?addr`,
`/xrefs?addr`, `/symbols?q&limit`, `/stop`.
