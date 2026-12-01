// Coverage of the loaded bank, then one status line per function decompile.
// No C is printed. Timeout seconds is the optional argument (default 20).
// @category M5
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;

public class M5Cover extends GhidraScript {

	@Override
	public void run() throws Exception {
		int timeout = getScriptArgs().length > 0 ? Integer.parseInt(getScriptArgs()[0]) : 20;
		long initialized = 0;
		long ff = 0;
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			if (!block.isInitialized()) {
				continue;
			}
			initialized += block.getSize();
			byte[] data = new byte[(int) block.getSize()];
			block.getBytes(block.getStart(), data);
			for (byte b : data) {
				if ((b & 0xFF) == 0xFF) {
					ff++;
				}
			}
		}
		long insnBytes = 0;
		int insns = 0;
		InstructionIterator it = currentProgram.getListing().getInstructions(true);
		while (it.hasNext()) {
			Instruction ins = it.next();
			insns++;
			insnBytes += ins.getLength();
		}
		int functions = currentProgram.getFunctionManager().getFunctionCount();
		println(String.format(
			"initialized %d ff %d instructions %d (%d bytes) functions %d undefined-non-ff %d",
			initialized, ff, insns, insnBytes, functions,
			initialized - ff - insnBytes));

		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		int ok = 0;
		int failed = 0;
		long slowest = 0;
		String slowName = "";
		FunctionIterator fns = currentProgram.getFunctionManager().getFunctions(true);
		while (fns.hasNext() && !monitor.isCancelled()) {
			Function fn = fns.next();
			int count = count(fn.getBody());
			long start = System.currentTimeMillis();
			DecompileResults res = decompiler.decompileFunction(fn, timeout, monitor);
			long ms = System.currentTimeMillis() - start;
			boolean done = res.decompileCompleted();
			int chars = 0;
			if (done && res.getDecompiledFunction() != null) {
				chars = res.getDecompiledFunction().getC().length();
				ok++;
			} else {
				failed++;
			}
			if (ms > slowest) {
				slowest = ms;
				slowName = fn.getName();
			}
			println(String.format("%04X %-16s insns %4d %5dms %s chars %d",
				fn.getEntryPoint().getOffset(), fn.getName(), count, ms,
				done ? "ok" : "FAIL", chars));
		}
		decompiler.dispose();
		println(String.format("decompiled %d failed %d slowest %s %dms", ok, failed, slowName, slowest));
	}

	private int count(AddressSetView body) {
		InstructionIterator it = currentProgram.getListing().getInstructions(body, true);
		int n = 0;
		while (it.hasNext()) {
			it.next();
			n++;
		}
		return n;
	}
}
