// Call-tree size from one entry. One line per depth: new functions,
// instructions in those functions, and calls with no constant target.
// Arg: address. Code must already be disassembled.
// @category M5
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;

public class M5Depth extends GhidraScript {

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length != 1) {
			println("usage: address");
			return;
		}
		Address entry = toAddr(M5Script.address(getScriptArgs()[0]));
		Function root = getFunctionContaining(entry);
		if (root == null) {
			println("no function " + entry);
			return;
		}
		Map<Long, Integer> depthOf = new HashMap<Long, Integer>();
		Map<Integer, List<Function>> byDepth = new HashMap<Integer, List<Function>>();
		ArrayDeque<Function> work = new ArrayDeque<Function>();
		depthOf.put(root.getEntryPoint().getOffset(), 0);
		work.add(root);
		int indirect = 0;
		while (!work.isEmpty() && !monitor.isCancelled()) {
			Function fn = work.remove();
			int depth = depthOf.get(fn.getEntryPoint().getOffset());
			byDepth.computeIfAbsent(depth, k -> new ArrayList<Function>()).add(fn);
			InstructionIterator it = currentProgram.getListing().getInstructions(fn.getBody(), true);
			while (it.hasNext()) {
				Instruction ins = it.next();
				if (!ins.getFlowType().isCall()) {
					continue;
				}
				Address target = callTarget(ins);
				if (target == null) {
					indirect++;
					continue;
				}
				Function callee = getFunctionContaining(target);
				if (callee == null) {
					indirect++;
					continue;
				}
				long key = callee.getEntryPoint().getOffset();
				if (depthOf.containsKey(key)) {
					continue;
				}
				depthOf.put(key, depth + 1);
				work.add(callee);
			}
		}
		int cumulativeInsns = 0;
		int cumulativeFns = 0;
		int max = 0;
		for (int d : byDepth.keySet()) {
			if (d > max) {
				max = d;
			}
		}
		int jumpOut = 0;
		for (Function fn : new ArrayList<Function>(depthOf.keySet().stream().map(k -> getFunctionAt(toAddr(k))).toList())) {
			if (fn == null) {
				continue;
			}
			InstructionIterator it = currentProgram.getListing().getInstructions(fn.getBody(), true);
			while (it.hasNext()) {
				Instruction ins = it.next();
				if (!ins.getFlowType().isJump()) {
					continue;
				}
				for (Reference ref : ins.getReferencesFrom()) {
					if (!ref.getReferenceType().isJump()) {
						continue;
					}
					Function dest = getFunctionContaining(ref.getToAddress());
					long key = dest == null ? -1 : dest.getEntryPoint().getOffset();
					if (dest == null || !depthOf.containsKey(key)) {
						jumpOut++;
						if (jumpOut <= 12) {
							println(String.format("jump out %04X %s -> %04X",
								ins.getAddress().getOffset(), ins, ref.getToAddress().getOffset()));
						}
					}
				}
			}
		}
		println("root " + root.getEntryPoint() + " indirect " + indirect + " jumps-out " + jumpOut);
		for (int d = 0; d <= max; d++) {
			List<Function> fns = byDepth.get(d);
			int insns = 0;
			int bytes = 0;
			if (fns != null) {
				for (Function fn : fns) {
					insns += count(fn.getBody());
					bytes += (int) fn.getBody().getNumAddresses();
				}
				cumulativeInsns += insns;
				cumulativeFns += fns.size();
				println(String.format("depth %d functions %d insns %d bytes %d cumulative %d/%d",
					d, fns.size(), insns, bytes, cumulativeFns, cumulativeInsns));
			}
		}
	}

	private static Address callTarget(Instruction ins) {
		for (Reference ref : ins.getReferencesFrom()) {
			if (ref.getReferenceType().isCall()) {
				return ref.getToAddress();
			}
		}
		return null;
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
