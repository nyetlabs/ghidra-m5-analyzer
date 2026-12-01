# M5.9.2 memory map

Bosch Motronic 5.9.2 on the AN87C196KR (MCS-96, little-endian). The external
flash is 128KB or 256KB. The CPU address space is 16 bits. Inside bank 0 the
file offset equals the CPU address. Bytes `0x000`-`0x1FF` are the internal
register file (`0xFF` in a dump) and are not imported.

A switched bank is a separate program. File offset `bank * 64KB + 0x200` is
CPU `0x200`, because `0x000`-`0x1FF` stays internal.

## Low bank

| CPU | What |
| --- | --- |
| `0x200`-`0xFFFF` | Bank 0 of the flash file, loaded at those addresses |
| `0x400`-`0x4FF` | Erased hole, left out of the byte sum |
| `0x1B00`-`0x1BFF` | Left out of the byte sum. Not always erased |
| `0x1F00`-`0x201F` | Hole. End is `0x2020` when the checksum code adds `#0x120`, `0x2000` when it adds `#0x100` |
| `0x2000`-`0x2012` | Lower 80C196KB interrupt vectors, one little-endian word each |
| `0x2018` | Chip configuration byte (CCB). `0xEE` on `8D0907558M` |
| `0x2030`-`0x203E` | Upper interrupt vectors |
| `0x2080` | Startup. The first instruction is `LD SP,#0x500` (`A1 00 05 18`). The little-endian word is `0x00A1`, which is that instruction, not a flash entry |
| `0xBF00` | Big-endian byte-sum word |
| `0xBF04` | Calibration word used only when a marker is present at `0x6900`, `0x7400`, or `0x6C00` |
| `0xBF06` | Ident block. `8D0907558M` names `M5.92`. `8D0907558E` names `M3.82` in this block |

The unmarked byte sum is `0x200`-`0xBEFF`, skipping the three holes, then 16KB
windows from `0xC000` (12 windows on a 256KB file, 5 on 128KB). Checked
against the sibling images:

| Image | Size | Stored word |
| --- | --- | --- |
| `8D0907558M-D01` | 256KB | `EA31` |
| `8D0907558E-D03` | 128KB | `EBCD` |

`csum_hole_end` in `patterns/m5-core.yaml` is the compare/add that selects the
`0x1F00` hole. It sits in an upper bank (`file 0x20C6D` on the M image,
`file 0x1BE57` on the E image), so it is not in the bank 0 program.

## Handlers on 8D0907558M

These targets are the vector words on that image, not fixed addresses. The
analyzer names whatever target the loaded image stores.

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
