// List instructions whose scalar operand is one of the address arguments.
// One line: instruction address, function entry, function name, instruction.
// Only code that is already disassembled is searched.
// @category M5
import java.util.HashSet;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;

public class M5Imm extends GhidraScript {

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length == 0) {
			println("usage: address...");
			return;
		}
		Set<Long> want = new HashSet<Long>();
		for (String arg : getScriptArgs()) {
			want.add(M5Script.address(arg) & 0xffff);
		}
		InstructionIterator it = currentProgram.getListing().getInstructions(true);
		int n = 0;
		while (it.hasNext() && !monitor.isCancelled()) {
			Instruction ins = it.next();
			if (!hits(ins, want)) {
				continue;
			}
			Function fn = getFunctionContaining(ins.getAddress());
			long entry = fn == null ? 0 : fn.getEntryPoint().getOffset();
			println(String.format("%04X %04X %s %s", ins.getAddress().getOffset(), entry,
				fn == null ? "-" : fn.getName(), ins));
			n++;
		}
		println("imms " + n);
	}

	private static boolean hits(Instruction ins, Set<Long> want) {
		for (int op = 0; op < ins.getNumOperands(); op++) {
			for (Object obj : ins.getOpObjects(op)) {
				if (obj instanceof Scalar) {
					long value = ((Scalar) obj).getUnsignedValue();
					if (want.contains(value) || want.contains(value & 0xffff)) {
						return true;
					}
				}
			}
		}
		return false;
	}
}
