// Apply an m5labels.py TSV, name the reset and interrupt entries, and
// write one decompiled C file per function. Args: labels.tsv outdir
// @category M5
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class M5Export extends GhidraScript {

	/** Entry and name. Targets are the 80C196KB vectors, checked against this image. */
	private static final long[][] ENTRIES = {
		{0x2080, 0},
		{0xC000, 0},
		{0x2924, 0},
		{0x233A, 0},
		{0x29DC, 0},
		{0x253E, 0},
		{0x13F8, 0},
		{0x28F3, 0},
		{0x28F4, 0},
		{0x28F5, 0},
		{0x28F6, 0},
		{0x28FF, 0},
		{0x2908, 0},
		{0x2909, 0},
		{0x290A, 0},
		{0x2B18, 0},
		{0x2949, 0},
		{0x24A1, 0},
		{0x290B, 0},
	};

	private static final String[] ENTRY_NAMES = {
		"VECTOR_Reset",
		"Main",
		"VECTOR_TimerOverflow",
		"VECTOR_ADComplete",
		"VECTOR_HSIData",
		"VECTOR_HSO",
		"VECTOR_HSI0",
		"VECTOR_SoftwareTimer",
		"VECTOR_SerialPort",
		"VECTOR_ExtInt",
		"VECTOR_Trap",
		"VECTOR_UnimplementedOpcode",
		"VECTOR_Transmit",
		"VECTOR_Receive",
		"VECTOR_HSIFIFO4",
		"VECTOR_Timer2Capture",
		"VECTOR_Timer2Overflow",
		"VECTOR_HSIFIFOFull",
		"VECTOR_NMI",
	};

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length != 2) {
			println("usage: labels.tsv outdir");
			return;
		}
		File labels = new File(getScriptArgs()[0]);
		File outdir = new File(getScriptArgs()[1]);
		Files.createDirectories(outdir.toPath());
		int[] counts = applyLabels(labels);
		int refs = addImmediateRefs(labels);
		int named = nameEntries();
		int files = decompile(outdir);
		println(String.format(
			"labels %d typed %d skipped %d refs %d named %d c-files %d",
			counts[0], counts[1], counts[2], refs, named, files));
	}

	/** @return labels, typed, skipped */
	private int[] applyLabels(File file) throws Exception {
		List<String> lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
		String[] header = lines.get(0).split("\t", -1);
		int ai = index(header, "addr");
		int ni = index(header, "name");
		int si = index(header, "size");
		int wi = index(header, "width");
		int ci = index(header, "comment");
		SymbolTable symbols = currentProgram.getSymbolTable();
		int labeled = 0;
		int typed = 0;
		int skipped = 0;
		for (String line : lines.subList(1, lines.size())) {
			monitor.checkCancelled();
			if (line.isEmpty()) {
				continue;
			}
			String[] field = line.split("\t", -1);
			Address addr = toAddr(Long.decode("0x" + field[ai]));
			if (!currentProgram.getMemory().contains(addr)) {
				skipped++;
				println("outside " + field[ni]);
				continue;
			}
			Instruction ins = getInstructionContaining(addr);
			if (ins != null) {
				skipped++;
				println(String.format("in code %s at %s", field[ni], addr));
				continue;
			}
			Symbol symbol = findName(symbols, addr, field[ni]);
			if (symbol == null) {
				try {
					symbol = symbols.createLabel(addr, field[ni], SourceType.IMPORTED);
				} catch (Exception e) {
					skipped++;
					println("label " + field[ni] + " " + e.getMessage());
					continue;
				}
			}
			Symbol prev = symbols.getPrimarySymbol(addr);
			if (prev == null || prev.getSource() == SourceType.DEFAULT
				|| prev.getName().startsWith("DAT_")) {
				symbol.setPrimary();
			}
			labeled++;
			if (ci >= 0 && !field[ci].isEmpty()) {
				setPlateComment(addr, field[ci]);
			}
			int size = Integer.parseInt(field[si]);
			int width = Integer.parseInt(field[wi]);
			Address end = addr.add(size - 1);
			if (!currentProgram.getMemory().contains(end)
				|| !currentProgram.getListing().isUndefined(addr, end)) {
				continue;
			}
			try {
				if (width == 0) {
					createAsciiString(addr, size);
				} else if (size == width) {
					createData(addr, width == 2 ? WordDataType.dataType : ByteDataType.dataType);
				} else {
					DataType element = width == 2 ? WordDataType.dataType : ByteDataType.dataType;
					createData(addr, new ArrayDataType(element, size / width, width));
				}
				typed++;
			} catch (Exception e) {
				println("type " + field[ni] + " " + e.getMessage());
			}
		}
		return new int[] {labeled, typed, skipped};
	}

	/** Point non-branch immediates that match a label at that label. */
	private int addImmediateRefs(File file) throws Exception {
		java.util.HashSet<Long> want = new java.util.HashSet<Long>();
		List<String> lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
		int ai = index(lines.get(0).split("\t", -1), "addr");
		for (String line : lines.subList(1, lines.size())) {
			if (!line.isEmpty()) {
				want.add(Long.decode("0x" + line.split("\t", -1)[ai]));
			}
		}
		int refs = 0;
		for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			if (ins.getFlowType().isCall() || ins.getFlowType().isJump()) {
				continue;
			}
			for (int op = 0; op < ins.getNumOperands(); op++) {
				Scalar scalar = ins.getScalar(op);
				if (scalar == null) {
					continue;
				}
				long value = scalar.getUnsignedValue() & 0xffff;
				if (!want.contains(value)) {
					continue;
				}
				currentProgram.getReferenceManager().addMemoryReference(
					ins.getAddress(), toAddr(value), RefType.DATA, SourceType.ANALYSIS, op);
				refs++;
			}
		}
		return refs;
	}

	private static Symbol findName(SymbolTable symbols, Address addr, String name) {
		for (Symbol symbol : symbols.getSymbols(addr)) {
			if (symbol.getName().equals(name)) {
				return symbol;
			}
		}
		return null;
	}

	private int nameEntries() throws Exception {
		int named = 0;
		for (int i = 0; i < ENTRY_NAMES.length; i++) {
			monitor.checkCancelled();
			Address addr = toAddr(ENTRIES[i][0]);
			String name = ENTRY_NAMES[i];
			Function fn = getFunctionAt(addr);
			if (fn == null) {
				Instruction ins = getInstructionAt(addr);
				if (ins == null && getInstructionContaining(addr) != null) {
					println("mid-instruction " + name + " at " + addr);
					continue;
				}
				if (ins == null) {
					disassemble(addr);
				}
				try {
					fn = createFunction(addr, name);
				} catch (Exception e) {
					println("no function " + name + " " + e.getMessage());
					continue;
				}
			}
			if (fn == null) {
				println("no function " + name);
				continue;
			}
			fn.setName(name, SourceType.USER_DEFINED);
			named++;
		}
		return named;
	}

	private int decompile(File outdir) throws Exception {
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		int files = 0;
		String image = currentProgram.getName().replaceFirst("\\.bin$", "");
		for (Function fn : currentProgram.getFunctionManager().getFunctions(true)) {
			monitor.checkCancelled();
			DecompileResults res = decompiler.decompileFunction(fn, 60, monitor);
			String body;
			if (res.decompileCompleted() && res.getDecompiledFunction() != null) {
				body = res.getDecompiledFunction().getC();
			} else {
				body = "/* decompile failed: " + res.getErrorMessage() + " */\n";
				println("FAIL " + fn.getName());
			}
			File dest = new File(outdir, M5Script.cFileName(fn.getName()));
			Files.writeString(dest.toPath(),
				M5Script.cText(image, fn.getEntryPoint().toString(), fn.getName(), body),
				StandardCharsets.UTF_8);
			files++;
		}
		decompiler.dispose();
		return files;
	}

	private static int index(String[] header, String name) {
		int at = Arrays.asList(header).indexOf(name);
		if (at < 0) {
			throw new IllegalArgumentException("TSV needs " + name);
		}
		return at;
	}
}
