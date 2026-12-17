// Seeds the 80C196KB interrupt table and the startup at CPU 0x2080.
// The word at 0x2080 reads as an address in the register file because those
// bytes are the startup instruction (LD SP,#imm). It is disassembled, not followed.
// m5ghidra init runs this after auto-analysis. Running it earlier loses the
// disassembly: analysis types the startup opcode as a pointer.
// The slot table is copied from m5ghidra.image.M5Vectors so this script runs
// when the extension is not installed. Tools > M5 > Seed Vectors is the GUI
// action and also labels the checksum, the 0x400 hole, and the ident.
// @category M5

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.SourceType;

/**
 * Headless seed for bank 0. The M5 Layout analyzer repeats this when the
 * extension is installed, and adds the checksum, hole, and ident labels.
 */
public class M5Seed extends GhidraScript {

	/** Slot, vector label, handler name. Keep in step with m5ghidra.image.M5Vectors. */
	private static final String[][] VECTORS = {
		{"2000", "VEC_TimerOverflow", "VECTOR_TimerOverflow"},
		{"2002", "VEC_ADComplete", "VECTOR_ADComplete"},
		{"2004", "VEC_HSIData", "VECTOR_HSIData"},
		{"2006", "VEC_HSO", "VECTOR_HSO"},
		{"2008", "VEC_HSI0", "VECTOR_HSI0"},
		{"200A", "VEC_SoftwareTimer", "VECTOR_SoftwareTimer"},
		{"200C", "VEC_SerialPort", "VECTOR_SerialPort"},
		{"200E", "VEC_ExtInt", "VECTOR_ExtInt"},
		{"2010", "VEC_Trap", "VECTOR_Trap"},
		{"2012", "VEC_UnimplementedOpcode", "VECTOR_UnimplementedOpcode"},
		{"2030", "VEC_Transmit", "VECTOR_Transmit"},
		{"2032", "VEC_Receive", "VECTOR_Receive"},
		{"2034", "VEC_HSIFIFO4", "VECTOR_HSIFIFO4"},
		{"2036", "VEC_Timer2Capture", "VECTOR_Timer2Capture"},
		{"2038", "VEC_Timer2Overflow", "VECTOR_Timer2Overflow"},
		{"203A", "VEC_ExtInt1", "VECTOR_ExtInt1"},
		{"203C", "VEC_HSIFIFOFull", "VECTOR_HSIFIFOFull"},
		{"203E", "VEC_NMI", "VECTOR_NMI"},
	};

	@Override
	protected void run() throws Exception {
		AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
		Listing listing = currentProgram.getListing();
		defineByte(listing, space.getAddress(0x2018), "CCB");
		int[] targets = new int[VECTORS.length];
		String[] names = new String[VECTORS.length];
		for (int i = 0; i < VECTORS.length; i++) {
			monitor.checkCancelled();
			int slot = Integer.parseInt(VECTORS[i][0], 16);
			Address at = space.getAddress(slot);
			defineWord(listing, at);
			label(at, VECTORS[i][1]);
			int target = getShort(at) & 0xffff;
			println(String.format("vector 0x%04X -> 0x%04X", slot, target));
			targets[i] = target;
			names[i] = VECTORS[i][2];
		}
		int reset = getShort(space.getAddress(0x2080)) & 0xffff;
		println(String.format("reset: 0x2080 -> 0x%04X", reset));
		// 0x2080 is the startup instruction, not a pointer to follow.
		startCode(space.getAddress(0x2080), "VECTOR_Reset");
		int n = 0;
		for (int i = 0; i < targets.length; i++) {
			monitor.checkCancelled();
			if (targets[i] < 0x200 || targets[i] == 0xffff) {
				continue;
			}
			startCode(space.getAddress(targets[i]), names[i]);
			n++;
		}
		println("seeded " + n + " vector targets");
	}

	private void defineWord(Listing listing, Address addr) throws Exception {
		Address end = addr.add(1);
		if (getInstructionAt(addr) != null || !listing.isUndefined(addr, end)) {
			return;
		}
		listing.createData(addr, WordDataType.dataType, 2);
	}

	private void defineByte(Listing listing, Address addr, String name) throws Exception {
		if (getInstructionAt(addr) == null && listing.isUndefined(addr, addr)) {
			listing.createData(addr, ByteDataType.dataType, 1);
		}
		label(addr, name);
	}

	private void label(Address addr, String name) throws Exception {
		if (currentProgram.getSymbolTable().getSymbol(name, addr, null) != null) {
			return;
		}
		createLabel(addr, name, true, SourceType.ANALYSIS);
	}

	private void startCode(Address entry, String name) throws Exception {
		if (!currentProgram.getMemory().contains(entry)) {
			return;
		}
		// Auto-analysis types the reset opcode, and sometimes a handler
		// entry, as data. Clear that unit, then disassemble.
		if (getDataAt(entry) != null && getInstructionAt(entry) == null) {
			clearListing(getDataAt(entry).getMinAddress(), getDataAt(entry).getMaxAddress());
		}
		if (getInstructionAt(entry) == null) {
			disassemble(entry);
		}
		Function fn = getFunctionAt(entry);
		if (fn == null) {
			fn = createFunction(entry, name);
		}
		if (fn != null && fn.getSymbol().getSource() == SourceType.DEFAULT) {
			fn.setName(name, SourceType.ANALYSIS);
		}
	}
}
