// Print a function as address, bytes, and the Ghidra instruction.
// Pass one or more entry addresses. With --write, an undefined entry is
// disassembled and turned into a function.
// @category M5
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class M5Func extends GhidraScript {

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length == 0) {
			println("usage: address...");
			return;
		}
		for (String arg : getScriptArgs()) {
			if (monitor.isCancelled()) {
				break;
			}
			Address entry = toAddr(M5Script.address(arg));
			Function fn = functionAt(entry);
			if (fn == null) {
				println("no function " + entry + "; rerun with --write");
				continue;
			}
			println(String.format("function %04X %04X-%04X", fn.getEntryPoint().getOffset(),
				fn.getBody().getMinAddress().getOffset(), fn.getBody().getMaxAddress().getOffset()));
			InstructionIterator it = currentProgram.getListing().getInstructions(fn.getBody(), true);
			int n = 0;
			while (it.hasNext() && n < 500) {
				Instruction ins = it.next();
				byte[] raw = ins.getBytes();
				println(String.format("  %04X %s %s", ins.getAddress().getOffset(),
					M5Script.hex(raw, 0, raw.length), ins));
				n++;
			}
			if (n == 500) {
				println("  truncated");
			}
			println("insns " + n);
		}
	}

	private Function functionAt(Address entry) {
		Function fn = getFunctionAt(entry);
		if (fn != null) {
			return fn;
		}
		try {
			if (getInstructionAt(entry) == null) {
				disassemble(entry);
			}
			return createFunction(entry, null);
		} catch (Exception e) {
			return null;
		}
	}
}
