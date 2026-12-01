// Decompile the function containing each address, with its callers.
// With --write, an undefined address is disassembled first.
// @category M5
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class M5Decomp extends GhidraScript {

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length == 0) {
			println("usage: address...");
			return;
		}
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		for (String arg : getScriptArgs()) {
			Address addr = toAddr(M5Script.address(arg));
			Function fn = getFunctionContaining(addr);
			if (fn == null) {
				try {
					disassemble(addr);
					fn = createFunction(addr, null);
				} catch (Exception e) {
					fn = null;
				}
			}
			println("==================== " + arg + " -> "
				+ (fn == null ? "NO FUNCTION" : fn.getName() + " @ " + fn.getEntryPoint()));
			if (fn == null) {
				println("rerun with --write");
				continue;
			}
			for (Reference ref : getReferencesTo(fn.getEntryPoint())) {
				Function caller = getFunctionContaining(ref.getFromAddress());
				println("  caller " + ref.getFromAddress() + " " + ref.getReferenceType()
					+ (caller == null ? "" : " in " + caller.getName()));
			}
			DecompileResults res = decompiler.decompileFunction(fn, 120, monitor);
			println(res.decompileCompleted()
				? res.getDecompiledFunction().getC()
				: "decompile failed: " + res.getErrorMessage());
		}
		decompiler.dispose();
	}
}
