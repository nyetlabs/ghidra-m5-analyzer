package m5ghidra.labels;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.TaskMonitor;

/**
 * Applies an {@code m5labels} TSV. Columns are {@code addr}, {@code name},
 * {@code size}, {@code width}, {@code comment}. Width 0 is an ASCII string,
 * 1 a byte, 2 a little-endian word. The first name at an address is primary.
 * {@code M5Export.java} copies these rules so the headless script can run
 * before this extension is installed.
 */
public final class M5LabelImporter {

	/** How many labels were created, typed, skipped, and referenced. */
	public record Result(int labels, int typed, int skipped, int refs) {
	}

	private M5LabelImporter() {
	}

	/** Labels the program from {@code file} and adds data references for matching immediates. */
	public static Result apply(Program program, File file, TaskMonitor monitor) throws Exception {
		List<String> lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
		if (lines.isEmpty()) {
			throw new IllegalArgumentException("empty TSV");
		}
		String[] header = lines.get(0).split("\t", -1);
		int addrCol = index(header, "addr");
		int nameCol = index(header, "name");
		int sizeCol = index(header, "size");
		int widthCol = index(header, "width");
		int commentCol = index(header, "comment");
		SymbolTable symbols = program.getSymbolTable();
		int labeled = 0;
		int typed = 0;
		int skipped = 0;
		HashSet<Long> want = new HashSet<>();
		for (String line : lines.subList(1, lines.size())) {
			monitor.checkCancelled();
			if (line.isEmpty()) {
				continue;
			}
			String[] field = line.split("\t", -1);
			long offset = Long.decode("0x" + field[addrCol]);
			want.add(offset);
			Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
			if (!program.getMemory().contains(addr)) {
				skipped++;
				continue;
			}
			Instruction instruction = program.getListing().getInstructionContaining(addr);
			if (instruction != null) {
				skipped++;
				continue;
			}
			Symbol symbol = findName(symbols, addr, field[nameCol]);
			if (symbol == null) {
				try {
					symbol = symbols.createLabel(addr, field[nameCol], SourceType.IMPORTED);
				}
				catch (Exception e) {
					skipped++;
					continue;
				}
			}
			Symbol previous = symbols.getPrimarySymbol(addr);
			if (previous == null || previous.getSource() == SourceType.DEFAULT
					|| previous.getName().startsWith("DAT_")) {
				symbol.setPrimary();
			}
			labeled++;
			if (commentCol >= 0 && commentCol < field.length && !field[commentCol].isEmpty()) {
				program.getListing().setComment(addr, CommentType.PLATE, field[commentCol]);
			}
			int size = Integer.parseInt(field[sizeCol]);
			int width = Integer.parseInt(field[widthCol]);
			if (size < 1) {
				continue;
			}
			Address end = addr.add(size - 1);
			if (!program.getMemory().contains(end)
					|| !program.getListing().isUndefined(addr, end)) {
				continue;
			}
			try {
				if (width == 0) {
					program.getListing().createData(addr,
						new ghidra.program.model.data.StringDataType(), size);
				}
				else if (size == width) {
					program.getListing().createData(addr,
						width == 2 ? WordDataType.dataType : ByteDataType.dataType);
				}
				else {
					DataType element = width == 2 ? WordDataType.dataType : ByteDataType.dataType;
					program.getListing().createData(addr,
						new ArrayDataType(element, size / width, width));
				}
				typed++;
			}
			catch (Exception e) {
				// The label stands when the range is not free to type.
			}
		}
		int refs = addImmediateRefs(program, want, monitor);
		return new Result(labeled, typed, skipped, refs);
	}

	private static int addImmediateRefs(Program program, HashSet<Long> want, TaskMonitor monitor)
			throws Exception {
		int refs = 0;
		for (Instruction instruction : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			if (instruction.getFlowType().isCall() || instruction.getFlowType().isJump()) {
				continue;
			}
			for (int op = 0; op < instruction.getNumOperands(); op++) {
				Scalar scalar = instruction.getScalar(op);
				if (scalar == null) {
					continue;
				}
				long value = scalar.getUnsignedValue() & 0xffff;
				if (!want.contains(value)) {
					continue;
				}
				program.getReferenceManager().addMemoryReference(instruction.getAddress(),
					program.getAddressFactory().getDefaultAddressSpace().getAddress(value),
					RefType.DATA, SourceType.ANALYSIS, op);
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

	private static int index(String[] header, String name) {
		int at = Arrays.asList(header).indexOf(name);
		if (at < 0 && !"comment".equals(name)) {
			throw new IllegalArgumentException("TSV needs " + name);
		}
		return at;
	}
}
