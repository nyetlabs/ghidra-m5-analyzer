// Apply an m5labels TSV, name handlers from this image's vector words, and
// write one decompiled C file per function. Args: labels.tsv outdir
// The TSV rules match m5ghidra.labels.M5LabelImporter. They are copied here
// so the script runs when the extension is not installed. Handler names
// follow the loaded vector words. They are not addresses from one calibration.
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

	/**
	 * Slot address and handler name. Same slots as m5ghidra.image.M5Vectors.
	 * Startup at 0x2080 is code, not a vector word, so it is not in this table.
	 */
	private static final String[][] VECTORS = {
		{"2000", "VECTOR_TimerOverflow"},
		{"2002", "VECTOR_ADComplete"},
		{"2004", "VECTOR_HSIData"},
		{"2006", "VECTOR_HSO"},
		{"2008", "VECTOR_HSI0"},
		{"200A", "VECTOR_SoftwareTimer"},
		{"200C", "VECTOR_SerialPort"},
		{"200E", "VECTOR_ExtInt"},
		{"2010", "VECTOR_Trap"},
		{"2012", "VECTOR_UnimplementedOpcode"},
		{"2030", "VECTOR_Transmit"},
		{"2032", "VECTOR_Receive"},
		{"2034", "VECTOR_HSIFIFO4"},
		{"2036", "VECTOR_Timer2Capture"},
		{"2038", "VECTOR_Timer2Overflow"},
		{"203A", "VECTOR_ExtInt1"},
		{"203C", "VECTOR_HSIFIFOFull"},
		{"203E", "VECTOR_NMI"},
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

	/** Names startup, then each handler whose vector word points into flash. */
	private int nameEntries() throws Exception {
		int named = 0;
		if (nameFunction(toAddr(0x2080), "VECTOR_Reset")) {
			named++;
		}
		for (String[] row : VECTORS) {
			monitor.checkCancelled();
			Address slot = toAddr(Long.parseLong(row[0], 16));
			if (!currentProgram.getMemory().contains(slot)) {
				continue;
			}
			int target = getShort(slot) & 0xffff;
			if (target < 0x200 || target == 0xffff) {
				continue;
			}
			if (nameFunction(toAddr(target), row[1])) {
				named++;
			}
		}
		return named;
	}

	private boolean nameFunction(Address addr, String name) throws Exception {
		Function fn = getFunctionAt(addr);
		if (fn == null) {
			Instruction ins = getInstructionAt(addr);
			if (ins == null && getInstructionContaining(addr) != null) {
				println("mid-instruction " + name + " at " + addr);
				return false;
			}
			if (ins == null) {
				disassemble(addr);
			}
			try {
				fn = createFunction(addr, name);
			} catch (Exception e) {
				println("no function " + name + " " + e.getMessage());
				return false;
			}
		}
		if (fn == null) {
			println("no function " + name);
			return false;
		}
		fn.setName(name, SourceType.USER_DEFINED);
		return true;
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
