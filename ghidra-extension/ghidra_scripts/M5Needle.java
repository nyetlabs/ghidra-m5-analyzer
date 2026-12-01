// Build a me7sum needle and mask from a disassembled run of instructions.
// Opcode bits stay fixed. Operand-value bits, including immediates, are wild.
// Args: address [count]. Count is the number of instructions and defaults to 16.
// With --write, an undefined address is disassembled first.
// @category M5
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Mask;
import ghidra.program.model.listing.Instruction;

public class M5Needle extends GhidraScript {

	private static final int DEFAULT_COUNT = 16;
	private static final int MAX_COUNT = 200;

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1 || args.length > 2) {
			println("usage: address [count]");
			return;
		}
		int count = args.length == 2 ? Integer.decode(args[1]) : DEFAULT_COUNT;
		if (count < 1 || count > MAX_COUNT) {
			println("count");
			return;
		}
		Address addr = toAddr(M5Script.address(args[0]));
		if (getInstructionAt(addr) == null && !define(addr)) {
			println("undefined " + addr + "; rerun with --write");
			return;
		}
		StringBuilder needle = new StringBuilder();
		StringBuilder mask = new StringBuilder();
		StringBuilder pattern = new StringBuilder();
		int produced = 0;
		for (int n = 0; n < count; n++) {
			Instruction ins = getInstructionAt(addr);
			if (ins == null) {
				println("undefined " + addr);
				break;
			}
			byte[] raw = ins.getBytes();
			byte[] keep = keepMask(ins, raw.length);
			println(String.format("  %04X %s %s", ins.getAddress().getOffset(),
				M5Script.hex(raw, 0, raw.length), ins));
			for (int i = 0; i < raw.length; i++) {
				int bits = keep[i] & 0xff;
				int value = raw[i] & bits;
				appendByte(needle, value);
				appendByte(mask, bits);
				pattern.append(nibble(bits >> 4, value >> 4));
				pattern.append(nibble(bits & 0xf, value & 0xf));
			}
			produced++;
			addr = ins.getMaxAddress().next();
		}
		if (produced == 0) {
			println("no instructions; rerun with --write");
			return;
		}
		println("insns " + produced);
		println("pattern " + pattern);
		println(cArray("needle", needle));
		println(cArray("mask", mask));
	}

	private boolean define(Address addr) {
		try {
			disassemble(addr);
			return getInstructionAt(addr) != null;
		} catch (Exception e) {
			return false;
		}
	}

	/** Opcode bits from the sleigh mask, with operand-value bits cleared. */
	private static byte[] keepMask(Instruction ins, int length) {
		byte[] keep = new byte[length];
		Mask fixed = ins.getPrototype().getInstructionMask();
		byte[] bits = fixed == null ? null : fixed.getBytes();
		for (int i = 0; i < length; i++) {
			keep[i] = (bits != null && i < bits.length) ? bits[i] : (byte) 0xff;
		}
		for (int op = 0; op < ins.getNumOperands(); op++) {
			Mask value = ins.getPrototype().getOperandValueMask(op);
			if (value == null || value.getBytes() == null) {
				continue;
			}
			byte[] operand = value.getBytes();
			for (int i = 0; i < length && i < operand.length; i++) {
				keep[i] &= (byte) ~operand[i];
			}
		}
		return keep;
	}

	private static void appendByte(StringBuilder out, int value) {
		if (out.length() > 0) {
			out.append(", ");
		}
		out.append(String.format("0x%02X", value & 0xff));
	}

	private static char nibble(int bits, int value) {
		if (bits != 0xf) {
			return 'X';
		}
		return Character.toUpperCase(Character.forDigit(value & 0xf, 16));
	}

	private static String cArray(String name, StringBuilder bytes) {
		String pad = name.equals("mask") ? "  " : " ";
		return "uint8_t" + pad + name + "[] = {" + bytes + "};";
	}
}
