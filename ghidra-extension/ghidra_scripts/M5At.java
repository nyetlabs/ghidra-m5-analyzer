// Function and calls containing each address. Read-only.
// @category M5
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class M5At extends GhidraScript {
	@Override
	public void run() throws Exception {
		for (String arg : getScriptArgs()) {
			Address addr = toAddr(M5Script.address(arg));
			Instruction ins = getInstructionContaining(addr);
			Function fn = getFunctionContaining(addr);
			println(String.format("%04X insn %s fn %s", addr.getOffset(),
				ins == null ? "-" : ins.getAddress() + " " + ins,
				fn == null ? "-" : fn.getEntryPoint() + " " + fn.getName()
					+ " " + fn.getBody().getMinAddress() + "-" + fn.getBody().getMaxAddress()));
			if (fn == null) {
				continue;
			}
			int calls = 0;
			for (Instruction i : currentProgram.getListing().getInstructions(fn.getBody(), true)) {
				if (!i.getFlowType().isCall()) {
					continue;
				}
				for (Reference ref : i.getReferencesFrom()) {
					if (ref.getReferenceType().isCall()) {
						println(String.format("  call %04X -> %04X", i.getAddress().getOffset(),
							ref.getToAddress().getOffset()));
						calls++;
					}
				}
			}
			println("  calls " + calls);
		}
	}
}
