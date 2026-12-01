// @category M5
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;

/** Follow startup and extra entries, then decompile functions that mention a high immediate. */
public class M5CsumFind extends GhidraScript {

	@Override
	public void run() throws Exception {
		List<Address> roots = new ArrayList<Address>();
		if (getScriptArgs().length == 0) {
			roots.add(toAddr(0x2080));
		}
		for (String arg : getScriptArgs()) {
			roots.add(toAddr(Long.decode(arg.startsWith("0x") || arg.startsWith("0X") ? arg : "0x" + arg)));
		}
		Set<Address> seen = new HashSet<Address>();
		Set<Address> queued = new HashSet<Address>();
		ArrayDeque<Address> work = new ArrayDeque<Address>();
		for (Address root : roots) {
			if (queued.add(root)) {
				work.add(root);
			}
		}
		int steps = 0;
		while (!work.isEmpty() && steps < 4000 && !monitor.isCancelled()) {
			Address addr = work.remove();
			if (!seen.add(addr)) {
				continue;
			}
			steps++;
			if (getInstructionAt(addr) == null) {
				disassemble(addr);
			}
			Instruction ins = getInstructionAt(addr);
			while (ins != null) {
				for (Reference ref : ins.getReferencesFrom()) {
					if (!ref.getReferenceType().isFlow()) {
						continue;
					}
					Address target = ref.getToAddress();
					if (target.getOffset() >= 0x200 && queued.add(target)) {
						work.add(target);
					}
				}
				Instruction next = ins.getNext();
				if (next == null || !next.getAddress().equals(ins.getMaxAddress().next())) {
					break;
				}
				ins = next;
			}
		}
		println("followed " + seen.size());

		Set<Long> reported = new HashSet<Long>();
		InstructionIterator it = currentProgram.getListing().getInstructions(true);
		while (it.hasNext()) {
			Instruction ins = it.next();
			long imm = highImm(ins);
			if (imm < 0) {
				continue;
			}
			long at = ins.getAddress().getOffset();
			if (at < 0x2080) {
				continue;
			}
			Function fn = getFunctionContaining(ins.getAddress());
			println(String.format("imm %04X at %04X %s %s", imm, at,
				fn == null ? "-" : fn.getName(), ins));
			if (fn != null && ((imm >= 0x0700 && imm < 0x1000) || (imm >= 0xA000 && imm < 0xC200))) {
				reported.add(fn.getEntryPoint().getOffset());
			}
		}

		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		int shown = 0;
		for (long entry : reported) {
			if (shown >= 8) {
				break;
			}
			Function fn = getFunctionAt(toAddr(entry));
			if (fn == null) {
				fn = createFunction(toAddr(entry), null);
			}
			if (fn == null) {
				continue;
			}
			println("==== " + fn.getName() + " @ " + fn.getEntryPoint());
			DecompileResults res = decompiler.decompileFunction(fn, 90, monitor);
			println(res.decompileCompleted()
				? res.getDecompiledFunction().getC()
				: "decompile failed: " + res.getErrorMessage());
			shown++;
		}
		decompiler.dispose();
	}

	private static long highImm(Instruction ins) {
		long found = -1;
		for (int op = 0; op < ins.getNumOperands(); op++) {
			for (Object obj : ins.getOpObjects(op)) {
				if (!(obj instanceof Scalar)) {
					continue;
				}
				long value = ((Scalar) obj).getUnsignedValue() & 0xffff;
				if (value >= 0x0700 && value < 0xff00) {
					found = value;
				}
			}
		}
		return found;
	}
}
