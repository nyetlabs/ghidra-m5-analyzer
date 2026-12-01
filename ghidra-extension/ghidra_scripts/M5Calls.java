// Print the calls reached from an entry, depth-first, in instruction order.
// Args: address [depth]. Depth defaults to 2. Code must already be disassembled.
// @category M5
import java.util.HashSet;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;

public class M5Calls extends GhidraScript {

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length < 1 || getScriptArgs().length > 2) {
			println("usage: address [depth]");
			return;
		}
		Address entry = toAddr(M5Script.address(getScriptArgs()[0]));
		int depth = getScriptArgs().length == 2 ? Integer.decode(getScriptArgs()[1]) : 2;
		if (getInstructionAt(entry) == null && getFunctionContaining(entry) == null) {
			println("undefined " + entry + "; rerun with --write");
			return;
		}
		walk(entry, depth, 0, new HashSet<Long>());
	}

	private void walk(Address entry, int depth, int level, Set<Long> seen) {
		if (!seen.add(entry.getOffset()) || level > depth) {
			return;
		}
		Function fn = getFunctionContaining(entry);
		Address start = fn == null ? entry : fn.getEntryPoint();
		String pad = "  ".repeat(level);
		println(pad + String.format("%04X %s", start.getOffset(), fn == null ? "-" : fn.getName()));
		InstructionIterator it = fn == null
			? currentProgram.getListing().getInstructions(entry, true)
			: currentProgram.getListing().getInstructions(fn.getBody(), true);
		int n = 0;
		while (it.hasNext() && n < 800 && !monitor.isCancelled()) {
			Instruction ins = it.next();
			n++;
			if (!ins.getFlowType().isCall()) {
				continue;
			}
			Address target = null;
			for (Reference ref : ins.getReferencesFrom()) {
				if (ref.getReferenceType().isCall()) {
					target = ref.getToAddress();
				}
			}
			println(pad + String.format("  %04X %s -> %s", ins.getAddress().getOffset(), ins,
				target == null ? "?" : String.format("%04X", target.getOffset())));
			if (target != null && level < depth) {
				walk(target, depth, level + 1, seen);
			}
		}
	}
}
