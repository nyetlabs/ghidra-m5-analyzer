package m5ghidra.needles;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Labels hits of the needles in {@code m5-core.yaml}. MCS-96 is byte aligned,
 * so every byte is searched. A needle marked unique is skipped when it hits
 * more than once.
 */
public final class M5Needles {

	private M5Needles() {
	}

	/** @return how many labels were applied */
	public static int apply(Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		List<Needle> needles;
		try {
			needles = load();
		}
		catch (IOException | IllegalArgumentException e) {
			log.appendMsg("M5 needles: " + e.getMessage());
			return 0;
		}
		Memory memory = program.getMemory();
		AddressSetView set = initialized(memory);
		int named = 0;
		for (Needle needle : needles) {
			monitor.checkCancelled();
			List<Address> hits = find(memory, set, needle, monitor);
			if (needle.unique && hits.size() > 1) {
				log.appendMsg(needle.name + ": " + hits.size() + " hits, expected 1; skipped");
				continue;
			}
			for (Address hit : hits) {
				try {
					program.getSymbolTable().createLabel(hit, needle.name, SourceType.ANALYSIS);
				}
				catch (Exception e) {
					log.appendMsg(needle.name + " @ " + hit + ": " + e.getMessage());
					continue;
				}
				if (needle.function) {
					new DisassembleCommand(hit, null, true).applyTo(program, monitor);
					if (program.getFunctionManager().getFunctionAt(hit) == null) {
						new CreateFunctionCmd(needle.name, hit, null, SourceType.ANALYSIS)
							.applyTo(program, monitor);
					}
				}
				named++;
				log.appendMsg("Labeled " + needle.name + " @ " + hit);
			}
		}
		return named;
	}

	private static List<Needle> load() throws IOException {
		try (InputStream in = M5Needles.class.getResourceAsStream("/m5-core.yaml")) {
			if (in == null) {
				throw new IOException("m5-core.yaml is not on the extension classpath");
			}
			return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
		}
	}

	/**
	 * Reads the {@code functions:} list in {@code m5-core.yaml}. Each item
	 * needs {@code name} and {@code needle_hex}. {@code unique} and
	 * {@code function} default to false. This is that file's shape only,
	 * not a general YAML parser.
	 */
	static List<Needle> parse(String text) {
		List<Needle> out = new ArrayList<>();
		Matcher matcher = Pattern.compile("-\\s*name:\\s*(\\S+)([\\s\\S]*?)(?=\\n\\s*-\\s*name:|\\z)")
			.matcher(text);
		while (matcher.find()) {
			String body = matcher.group(2);
			Needle needle = new Needle(matcher.group(1));
			String hex = field(body, "needle_hex");
			if (hex == null) {
				throw new IllegalArgumentException(needle.name + ": needle_hex required");
			}
			String[] tokens = hex.replaceAll("[\"\\s]", "").split("(?<=\\G..)");
			needle.bytes = new byte[tokens.length];
			needle.mask = new byte[tokens.length];
			for (int i = 0; i < tokens.length; i++) {
				if (!tokens[i].equals("??")) {
					needle.mask[i] = (byte) 0xFF;
					needle.bytes[i] = (byte) Integer.parseInt(tokens[i], 16);
				}
			}
			needle.unique = "true".equals(field(body, "unique"));
			needle.function = "true".equals(field(body, "function"));
			out.add(needle);
		}
		return out;
	}

	private static String field(String body, String key) {
		Matcher found = Pattern.compile("\\n\\s*" + key + ":\\s*(.*)").matcher(body);
		return found.find() ? found.group(1).trim() : null;
	}

	private static AddressSet initialized(Memory memory) {
		AddressSet out = new AddressSet();
		for (MemoryBlock block : memory.getBlocks()) {
			if (block.isInitialized()) {
				out.add(block.getStart(), block.getEnd());
			}
		}
		return out;
	}

	private static List<Address> find(Memory memory, AddressSetView set, Needle needle,
			TaskMonitor monitor) throws CancelledException {
		List<Address> hits = new ArrayList<>();
		for (AddressRange range : set.getAddressRanges()) {
			Address start = range.getMinAddress();
			Address hit;
			while (start != null && (hit = memory.findBytes(start, range.getMaxAddress(),
				needle.bytes, needle.mask, true, monitor)) != null) {
				monitor.checkCancelled();
				hits.add(hit);
				start = hit.next();
			}
		}
		return hits;
	}

	static final class Needle {
		final String name;
		byte[] bytes;
		byte[] mask;
		boolean unique;
		boolean function;

		Needle(String name) {
			this.name = name;
		}
	}
}
