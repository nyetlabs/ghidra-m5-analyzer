package m5ghidra.program;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import m5ghidra.image.M5Image;
import m5ghidra.image.M5Vectors;

/**
 * Labels the low-bank vector table, chip-configuration byte, startup, and
 * checksum word. Upper banks share the CPU addresses, so this runs only when
 * the ident block at {@code 0xBF06} names M5.9.
 */
public final class M5Programmer {

	private M5Programmer() {
	}

	/** True when CPU {@code 0xBF06} holds an M5.9 or M3.8 ident. That is bank 0 only. */
	public static boolean isLowBank(Program program) {
		return M5Image.family(ascii(program, M5Image.IDENT, M5Image.IDENT_END - M5Image.IDENT));
	}

	/**
	 * Defines vector words before it disassembles their targets, so a handler
	 * that falls through does not consume the table.
	 *
	 * @return how many handler functions were created or already present
	 */
	public static int seed(Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		Listing listing = program.getListing();
		defineByte(program, space.getAddress(M5Vectors.CCB), "CCB",
			"80C196 chip configuration byte");
		labelChecksum(program, space);
		labelHole(program, space, listing);
		labelIdent(program, space);
		int[] targets = new int[M5Vectors.SLOTS.length];
		for (int i = 0; i < M5Vectors.SLOTS.length; i++) {
			monitor.checkCancelled();
			M5Vectors.Slot slot = M5Vectors.SLOTS[i];
			Address at = space.getAddress(slot.address());
			targets[i] = -1;
			if (!program.getMemory().contains(at)) {
				continue;
			}
			defineWord(listing, at);
			label(program, at, slot.slot(), null);
			int target = word(program, at);
			log.appendMsg(String.format("vector 0x%04X -> 0x%04X", slot.address(), target));
			if (target >= M5Image.FLASH_BASE && target != 0xFFFF) {
				targets[i] = target;
			}
		}
		int reset = word(program, space.getAddress(M5Vectors.RESET));
		log.appendMsg(String.format("reset: 0x2080 -> 0x%04X", reset));
		// 0x2080 is the startup instruction, not a pointer to follow.
		startCode(program, space.getAddress(M5Vectors.RESET), M5Vectors.RESET_HANDLER, monitor, log);
		int handlers = 0;
		for (int i = 0; i < targets.length; i++) {
			monitor.checkCancelled();
			if (targets[i] < 0) {
				continue;
			}
			if (startCode(program, space.getAddress(targets[i]), M5Vectors.SLOTS[i].handler(),
					monitor, log)) {
				handlers++;
			}
		}
		log.appendMsg("seeded " + handlers + " vector targets");
		return handlers;
	}

	/** Multi-line description of whatever part of the low bank is loaded. */
	public static String report(Program program) {
		StringBuilder out = new StringBuilder();
		out.append(program.getName()).append('\n');
		out.append(program.getLanguageID().getIdAsString()).append('\n');
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			out.append(String.format("%s %s-%s%n", block.getName(), block.getStart(), block.getEnd()));
		}
		if (!isLowBank(program)) {
			out.append("no M5.9 or M3.8 ident at 0xBF06 (upper bank, or not this family)\n");
			return out.toString();
		}
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		int reset = word(program, space.getAddress(M5Vectors.RESET));
		out.append(String.format("reset word 0x2080 = 0x%04X (startup is the code at 0x2080)%n", reset));
		out.append(String.format("CCB 0x2018 = 0x%02X%n", ubyte(program, M5Vectors.CCB)));
		for (M5Vectors.Slot slot : M5Vectors.SLOTS) {
			int target = word(program, space.getAddress(slot.address()));
			out.append(String.format("%04X %s -> %04X%n", slot.address(), slot.handler(), target));
		}
		int stored = (ubyte(program, M5Image.SUMMARY) << 8) | ubyte(program, M5Image.SUMMARY + 1);
		out.append(String.format("checksum word 0xBF00 = %04X (big-endian; m5probe checks the file)%n",
			stored));
		String ident = ascii(program, M5Image.IDENT, M5Image.IDENT_END - M5Image.IDENT).trim();
		out.append("ident ").append(ident).append('\n');
		return out.toString();
	}

	private static void labelChecksum(Program program, AddressSpace space) {
		Address addr = space.getAddress(M5Image.SUMMARY);
		if (!program.getMemory().contains(addr)) {
			return;
		}
		int stored = (ubyte(program, M5Image.SUMMARY) << 8) | ubyte(program, M5Image.SUMMARY + 1);
		label(program, addr, "CSUM_SUMMARY",
			String.format("big-endian byte sum 0x%04X", stored));
	}

	private static void labelIdent(Program program, AddressSpace space) {
		String text = ascii(program, M5Image.IDENT, M5Image.IDENT_END - M5Image.IDENT);
		int start = indexOfPart(text);
		if (start < 0) {
			return;
		}
		label(program, space.getAddress(M5Image.IDENT + start), "IDENT", text.trim());
	}

	/** Where the part number starts inside a padded ident block. */
	private static int indexOfPart(String text) {
		// "8D0907558..." is the part number. Some images pad the block, so
		// the label goes on that text, or on the first digit if it is absent.
		int part = text.indexOf("8D0");
		if (part >= 0) {
			return part;
		}
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			if (c >= '0' && c <= '9') {
				return i;
			}
		}
		return M5Image.family(text) ? 0 : -1;
	}

	private static void labelHole(Program program, AddressSpace space, Listing listing) {
		Address start = space.getAddress(M5Image.HOLE_400);
		Address end = space.getAddress(0x4FF);
		if (!program.getMemory().contains(start) || !program.getMemory().contains(end)) {
			return;
		}
		byte[] raw = new byte[0x100];
		try {
			program.getMemory().getBytes(start, raw);
		}
		catch (MemoryAccessException e) {
			return;
		}
		for (byte b : raw) {
			if ((b & 0xff) != 0xff) {
				return;
			}
		}
		if (listing.isUndefined(start, end)) {
			try {
				listing.createData(start, new ArrayDataType(ByteDataType.dataType, 0x100, 1));
			}
			catch (Exception e) {
				// A label still marks the hole when the range is partly defined.
			}
		}
		label(program, start, "HOLE_400", "erased 0x400-0x4FF, left out of the byte sum");
	}

	private static boolean startCode(Program program, Address entry, String name,
			TaskMonitor monitor, MessageLog log) {
		if (!program.getMemory().contains(entry)) {
			return false;
		}
		Listing listing = program.getListing();
		// Auto-analysis types the reset opcode as a pointer into the register
		// file, and types handler entries as data. Clear that unit, then disassemble.
		Data data = listing.getDataAt(entry);
		if (data != null && listing.getInstructionAt(entry) == null) {
			listing.clearCodeUnits(data.getMinAddress(), data.getMaxAddress(), false);
		}
		if (listing.getInstructionAt(entry) == null) {
			new DisassembleCommand(entry, null, true).applyTo(program, monitor);
		}
		Function fn = program.getFunctionManager().getFunctionAt(entry);
		if (fn == null) {
			new CreateFunctionCmd(name, entry, null, SourceType.ANALYSIS).applyTo(program, monitor);
			fn = program.getFunctionManager().getFunctionAt(entry);
		}
		if (fn == null) {
			log.appendMsg("no function " + name + " at " + entry);
			return false;
		}
		if (fn.getSymbol().getSource() == SourceType.DEFAULT) {
			try {
				fn.setName(name, SourceType.ANALYSIS);
			}
			catch (Exception e) {
				log.appendMsg("name " + name + " " + e.getMessage());
			}
		}
		return true;
	}

	private static void defineWord(Listing listing, Address addr) {
		try {
			if (listing.getInstructionAt(addr) != null || !listing.isUndefined(addr, addr.add(1))) {
				return;
			}
			listing.createData(addr, WordDataType.dataType, 2);
		}
		catch (Exception e) {
			// Already defined. The label is still applied.
		}
	}

	private static void defineByte(Program program, Address addr, String name, String comment) {
		Listing listing = program.getListing();
		try {
			if (listing.getInstructionAt(addr) == null && listing.isUndefined(addr, addr)) {
				listing.createData(addr, ByteDataType.dataType, 1);
			}
		}
		catch (Exception e) {
			// Already defined.
		}
		label(program, addr, name, comment);
	}

	private static void label(Program program, Address addr, String name, String comment) {
		SymbolTable symbols = program.getSymbolTable();
		try {
			if (symbols.getSymbol(name, addr, null) == null) {
				symbols.createLabel(addr, name, SourceType.ANALYSIS);
			}
		}
		catch (Exception e) {
			return;
		}
		if (comment != null && !comment.isEmpty()) {
			program.getListing().setComment(addr, CommentType.PLATE, comment);
		}
	}

	private static int word(Program program, Address addr) {
		byte[] raw = read(program, addr, 2);
		return (raw[0] & 0xff) | ((raw[1] & 0xff) << 8);
	}

	private static int ubyte(Program program, long offset) {
		Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		return read(program, addr, 1)[0] & 0xff;
	}

	private static byte[] read(Program program, Address addr, int length) {
		byte[] raw = new byte[length];
		try {
			program.getMemory().getBytes(addr, raw);
		}
		catch (MemoryAccessException e) {
			return raw;
		}
		return raw;
	}

	private static String ascii(Program program, int start, int length) {
		Memory memory = program.getMemory();
		Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(start);
		if (!memory.contains(addr)) {
			return "";
		}
		byte[] raw = new byte[length];
		try {
			int n = memory.getBytes(addr, raw);
			return new String(raw, 0, Math.max(n, 0), java.nio.charset.StandardCharsets.US_ASCII);
		}
		catch (MemoryAccessException e) {
			return "";
		}
	}

}
