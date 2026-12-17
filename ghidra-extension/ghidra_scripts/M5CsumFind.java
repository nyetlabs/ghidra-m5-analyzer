// Search aid. This is not the byte-sum check; m5probe computes that.
// Walks from 0x2080, or from the addresses you pass, disassembling as it
// goes. Prints instructions at or after 0x2080 whose immediate is in
// 0x0700-0xFEFF. Decompiles up to 8 functions that use an immediate in
// 0x0700-0x0FFF or 0xA000-0xC1FF. Those windows are search filters, not the
// checksum holes in docs/m5-memory-map.md. Pass --write.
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

/** Walk code from the given roots and decompile functions that use a searched immediate. */
public class M5CsumFind extends GhidraScript {

	private static final int RESET = 0x2080;
	/** Immediates at least this big are printed. 0xFF00 and above are not. */
	private static final int REPORT_IMM = 0x0700;
	private static final int REPORT_IMM_END = 0xFF00;
	/** Narrower windows. A function that uses one of these is decompiled. */
	private static final int WINDOW_A = 0x0700;
	private static final int WINDOW_A_END = 0x1000;
	private static final int WINDOW_B = 0xA000;
	private static final int WINDOW_B_END = 0xC200;
	private static final int MAX_FOLLOW = 4000;
	private static final int MAX_DECOMPILE = 8;

	@Override
	public void run() throws Exception {
		List<Address> roots = new ArrayList<Address>();
		if (getScriptArgs().length == 0) {
			roots.add(toAddr(RESET));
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
		while (!work.isEmpty() && steps < MAX_FOLLOW && !monitor.isCancelled()) {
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
			if (at < RESET) {
				continue;
			}
			Function fn = getFunctionContaining(ins.getAddress());
			println(String.format("imm %04X at %04X %s %s", imm, at,
				fn == null ? "-" : fn.getName(), ins));
			if (fn != null && inWindow(imm)) {
				reported.add(fn.getEntryPoint().getOffset());
			}
		}

		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		int shown = 0;
		for (long entry : reported) {
			if (shown >= MAX_DECOMPILE) {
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
				if (value >= REPORT_IMM && value < REPORT_IMM_END) {
					found = value;
				}
			}
		}
		return found;
	}

	private static boolean inWindow(long imm) {
		return (imm >= WINDOW_A && imm < WINDOW_A_END)
			|| (imm >= WINDOW_B && imm < WINDOW_B_END);
	}
}
