# M5.9.2 memory map

Bosch Motronic 5.9.2 and M3.82 on the 87C196 (MCS-96, little-endian).
AN87C196KR and AN87C196KK are field parts. Only `06A906018CG` is named as
KR. The ordering suffix on `8D0907558M` and `8D0907558E` is not recorded.
`8D0907558E` is M3.82 and uses this map. External flash is 128KB or 256KB.
The CPU can see 64KB at a time, so each bank is its own Ghidra program.
The vector table below is the 80C196KB layout. That names the slots, not
the part.

Inside bank 0 the file offset equals the CPU address. Bytes `0x000`-`0x1FF`
are the on-chip register file (`0xFF` in a dump) and are not imported. A
higher bank is loaded the same way: file offset `bank * 64KB + 0x200` is
CPU `0x200`, because `0x000`-`0x1FF` stays internal. The table below is
bank 0 only. Those CPU addresses in an upper bank are different flash.

## Bank 0

| CPU | What |
| --- | --- |
| `0x200`-`0xFFFF` | Bank 0 of the flash file, loaded at those addresses |
| `0x400`-`0x4FF` | Erased hole, left out of the byte sum |
| `0x1B00`-`0x1BFF` | Left out of the byte sum. Not always erased |
| `0x1F00`-`0x201F` | Third hole when the checksum adds `#0x120`. Exclusive end `0x2020` |
| `0x2000`-`0x2012` | Lower 80C196KB interrupt vectors, one little-endian word each |
| `0x2018` | Chip configuration byte (CCB). `0xEE` on `8D0907558M` |
| `0x2030`-`0x203E` | Upper interrupt vectors |
| `0x2080` | Startup. The first instruction is `LD SP,#0x500` (`A1 00 05 18`). The little-endian word is `0x00A1`, which is that instruction, not a flash entry |
| `0xBF00` | Big-endian byte-sum word |
| `0xBF04` | Calibration word, used only when a marker is present at `0x6900`, `0x7400`, or `0x6C00` |
| `0xBF06` | Ident block. `8D0907558M` stores `M5.92` here. `8D0907558E` stores `M3.82` and still uses this map |

When the checksum adds `#0x100`, that hole stops at `0x2000`. When it
adds `#0x120`, the hole ends at `0x2020` and overlaps the vector table, so
the lower vectors sit inside a range the checksum skips. The vectors are
still real code pointers. The hole is only a gap in the sum.

## Byte sum

`m5probe` adds bytes, keeps the low 16 bits, and compares that to the
big-endian word at `0xBF00`.

- `0x200` through `0xBEFF`, skipping the three holes above.
- Then 16KB windows from `0xC000`. A 256KB file has 12 windows. A 128KB
  file has 5. `0xC000` is the start of that region, not a function entry.

The length of the third hole is not fixed in the file header. The checksum
routine adds either `#0x100` or `#0x120` to `0x1F00`. `m5probe` finds that
immediate across a short gap. The analyzer needle `csum_hole_end` requires
the prefix `00 1F F2 88 F2 F4 D7 04` and `ADD #0x01xx` (`65 ?? 01`). It
does not allow the gap. On the reference images that instruction is in an
upper bank (`file 0x20C6D` on the M image, `file 0x1BE57` on the E image),
so it is not in the bank 0 program.

Checked against the images in
[ghidra-me7-analyzer](https://github.com/nyetlabs/ghidra-me7-analyzer)
`example-corpus/images/8D0907558/` (local checkout
`../ghidra-me7-analyzer`). The same files are in the private
[ecu-corpus](https://github.com/nyetlabs/ecu-corpus) when you have access.
Set `ECU_CORPUS` if that checkout is not `../ecu-corpus`.

| Image | Size | Clock | Stored word |
| --- | --- | --- | --- |
| `8D0907558M-D01` | 256KB | 16 MHz (`07 80 5f 80` once) | `EA31` |
| `8D0907558E-D03` | 128KB | 12 MHz (`05 80 47 80` once) | `EBCD` |

## Handlers on 8D0907558M

These targets are the vector words on that image. Another calibration
stores different targets at the same slots. The analyzer names whatever
target the loaded image has. `0xFFFF` means the slot is erased and is not
disassembled.

| Slot | Target | Name |
| --- | --- | --- |
| `0x2000` | `0x2924` | `VECTOR_TimerOverflow` |
| `0x2002` | `0x233A` | `VECTOR_ADComplete` |
| `0x2004` | `0x29DC` | `VECTOR_HSIData` |
| `0x2006` | `0x253E` | `VECTOR_HSO` |
| `0x2008` | `0x13F8` | `VECTOR_HSI0` |
| `0x200A` | `0x28F3` | `VECTOR_SoftwareTimer` |
| `0x200C` | `0x28F4` | `VECTOR_SerialPort` |
| `0x200E` | `0x28F5` | `VECTOR_ExtInt` |
| `0x2010` | `0x28F6` | `VECTOR_Trap` |
| `0x2012` | `0x28FF` | `VECTOR_UnimplementedOpcode` |
| `0x2030` | `0x2908` | `VECTOR_Transmit` |
| `0x2032` | `0x2909` | `VECTOR_Receive` |
| `0x2034` | `0x290A` | `VECTOR_HSIFIFO4` |
| `0x2036` | `0x2B18` | `VECTOR_Timer2Capture` |
| `0x2038` | `0x2949` | `VECTOR_Timer2Overflow` |
| `0x203A` | `0xFFFF` | `VECTOR_ExtInt1` (erased, not disassembled) |
| `0x203C` | `0x24A1` | `VECTOR_HSIFIFOFull` |
| `0x203E` | `0x290B` | `VECTOR_NMI` |

`0x28F3`-`0x28F5` are single `RET` stubs on this image.
