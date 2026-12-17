// Rebuild a function around an instruction Ghidra split or left undefined.
// The address must be the first byte of an instruction. The entry is the
// instruction after the nearest preceding RET (or other instruction that
// does not fall through) found by walking backward.
// This deletes functions it disagrees with. Pass --write.
// Args: address...
//       local address...   keep far jumps as edges instead of following them
// @category M5
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class M5Around extends GhidraScript {

	private static final int MAX_BACK = 600;
	private static final int MAX_INSN = 7;

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length == 0) {
			println("usage: address...");
			return;
		}
		if (getScriptArgs()[0].equals("local")) {
			for (int i = 1; i < getScriptArgs().length; i++) {
				monitor.checkCancelled();
				localSite(toAddr(M5Script.address(getScriptArgs()[i])));
			}
			return;
		}
		for (String arg : getScriptArgs()) {
			monitor.checkCancelled();
			Address site = toAddr(M5Script.address(arg));
			println("==== site " + site);
			clearOverlap(site);
			Address entry = entryBefore(site);
			if (entry == null) {
				println("no entry");
				continue;
			}
			Function existing = getFunctionContaining(site);
			if (existing != null && !existing.getEntryPoint().equals(entry)) {
				removeFunction(existing);
			}
			Function fn = define(entry);
			if (fn == null || !fn.getBody().contains(site)) {
				println("entry " + entry + " does not cover " + site);
				continue;
			}
			println(String.format("function %04X %s %04X-%04X insns %d",
				fn.getEntryPoint().getOffset(), fn.getName(),
				fn.getBody().getMinAddress().getOffset(),
				fn.getBody().getMaxAddress().getOffset(), count(fn)));
			List<Address> callees = callsFrom(fn);
			for (Address callee : callees) {
				Function c = define(callee);
				println("  call " + callee + (c == null ? " FAIL" : " " + c.getName()));
			}
			List<Address> callers = callersOf(fn.getEntryPoint());
			println("  callers " + callers.size());
			int shown = 0;
			for (Address call : callers) {
				if (shown == 8) {
					break;
				}
				Address callerEntry = entryBefore(call);
				if (callerEntry == null) {
					continue;
				}
				Function caller = define(callerEntry);
				if (caller == null) {
					continue;
				}
				println(String.format("  caller %04X in %04X %s", call.getOffset(),
					caller.getEntryPoint().getOffset(), caller.getName()));
				shown++;
			}
		}
	}

	/** Follow fallthrough and local branches, and keep far jumps as edges. */
	private void localSite(Address site) throws Exception {
		println("==== site " + site);
		clearOverlap(site);
		Address entry = entryBefore(site);
		if (entry == null) {
			println("no entry");
			return;
		}
		long lo = entry.getOffset();
		long hi = lo + 0x500;
		Function other = getFunctionAfter(entry);
		while (other != null && other.getEntryPoint().getOffset() <= hi) {
			Function next = getFunctionAfter(other.getEntryPoint());
			removeFunction(other);
			other = next;
		}
		ArrayDeque<Address> work = new ArrayDeque<Address>();
		Set<Long> seen = new HashSet<Long>();
		work.add(entry);
		int n = 0;
		while (!work.isEmpty() && n < 500 && !monitor.isCancelled()) {
			Address addr = work.remove();
			if (!seen.add(addr.getOffset())) {
				continue;
			}
			if (addr.getOffset() < lo || addr.getOffset() > hi) {
				println(String.format("  far %04X", addr.getOffset()));
				continue;
			}
			Instruction ins = getInstructionAt(addr);
			if (ins == null && !one(addr)) {
				println("  stop " + addr);
				continue;
			}
			ins = getInstructionAt(addr);
			if (ins == null) {
				continue;
			}
			n++;
			if (ins.getFlowType().hasFallthrough()) {
				work.add(ins.getAddress().add(ins.getLength()));
			}
			Address[] flows = ins.getFlows();
			if (flows == null) {
				continue;
			}
			for (Address dest : flows) {
				if (ins.getFlowType().isCall() || dest.getOffset() < lo || dest.getOffset() > hi) {
					println(String.format("  edge %04X %s -> %04X",
						ins.getAddress().getOffset(), ins.getMnemonicString(), dest.getOffset()));
				} else if (!ins.getFlowType().isFallthrough()) {
					work.add(dest);
				}
			}
		}
		Function fn = getFunctionAt(entry);
		if (fn != null) {
			removeFunction(fn);
		}
		fn = createFunction(entry, null);
		if (fn == null) {
			println("no function " + entry);
			return;
		}
		println(String.format("function %04X %s %04X-%04X insns %d walked %d",
			fn.getEntryPoint().getOffset(), fn.getName(),
			fn.getBody().getMinAddress().getOffset(),
			fn.getBody().getMaxAddress().getOffset(), count(fn), n));
	}

	/** Drop instructions that overlap this opcode but do not start on it. */
	private void clearOverlap(Address site) throws Exception {
		Address last = site.add(MAX_INSN - 1);
		Address addr = site;
		while (addr.compareTo(last) <= 0) {
			Instruction ins = getInstructionContaining(addr);
			if (ins != null && !ins.getAddress().equals(site)) {
				Function owner = getFunctionContaining(ins.getAddress());
				if (owner != null) {
					removeFunction(owner);
				}
				Address next = ins.getMaxAddress().add(1);
				clearListing(ins.getAddress(), ins.getMaxAddress());
				addr = next;
				continue;
			}
			addr = addr.add(1);
		}
	}

	/** Instruction after the RET that reaches site, walking backward. */
	private Address entryBefore(Address site) throws Exception {
		if (getInstructionAt(site) == null && !one(site)) {
			return null;
		}
		Address boundary = site;
		for (int n = 0; n < MAX_BACK && !monitor.isCancelled(); n++) {
			Address prev = previous(boundary);
			if (prev == null) {
				return boundary;
			}
			Instruction ins = getInstructionAt(prev);
			if (ins == null) {
				return boundary;
			}
			if (!ins.getFlowType().hasFallthrough() || ins.getMnemonicString().equalsIgnoreCase("SKIP")) {
				return boundary;
			}
			boundary = prev;
		}
		return boundary;
	}

	/** Longest instruction that ends exactly at boundary. */
	private Address previous(Address boundary) throws Exception {
		for (int len = MAX_INSN; len >= 1; len--) {
			Address cand = boundary.subtract(len);
			if (cand.getOffset() < 0x200 || !currentProgram.getMemory().contains(cand)) {
				continue;
			}
			Instruction overlap = getInstructionContaining(cand);
			if (overlap != null && !overlap.getAddress().equals(cand)) {
				continue;
			}
			Instruction ins = getInstructionAt(cand);
			if (ins == null) {
				if (!one(cand)) {
					continue;
				}
				ins = getInstructionAt(cand);
			}
			if (ins == null) {
				continue;
			}
			Address end = ins.getAddress().add(ins.getLength());
			if (end.equals(boundary)) {
				return cand;
			}
			clearListing(ins.getAddress(), ins.getMaxAddress());
		}
		return null;
	}

	/** Disassemble a single instruction, or return false. */
	private boolean one(Address addr) {
		Address end = addr.add(MAX_INSN - 1);
		MemoryBlock block = currentProgram.getMemory().getBlock(addr);
		if (block == null || !block.contains(end)) {
			end = block == null ? addr : block.getEnd();
		}
		DisassembleCommand cmd = new DisassembleCommand(addr, new AddressSet(addr, end), false);
		if (!cmd.applyTo(currentProgram, monitor)) {
			return false;
		}
		Instruction ins = getInstructionAt(addr);
		return ins != null;
	}

	private Function define(Address entry) throws Exception {
		Address addr = entry;
		Instruction last = null;
		for (int n = 0; n < 120 && !monitor.isCancelled(); n++) {
			Instruction ins = getInstructionAt(addr);
			if (ins == null) {
				if (!one(addr)) {
					break;
				}
				ins = getInstructionAt(addr);
				if (ins == null) {
					break;
				}
			}
			last = ins;
			if (!ins.getFlowType().hasFallthrough()) {
				break;
			}
			addr = ins.getAddress().add(ins.getLength());
		}
		Function fn = getFunctionAt(entry);
		if (fn != null) {
			removeFunction(fn);
		}
		fn = createFunction(entry, null);
		if (fn != null && last != null && !last.getFlowType().hasFallthrough()) {
			for (Reference ref : last.getReferencesFrom()) {
				if (ref.getReferenceType().isJump()) {
					println("  tail " + last.getAddress() + " -> " + ref.getToAddress());
				}
			}
		}
		return fn;
	}

	private List<Address> callsFrom(Function fn) {
		Set<Address> out = new LinkedHashSet<Address>();
		for (Instruction ins : currentProgram.getListing().getInstructions(fn.getBody(), true)) {
			if (!ins.getFlowType().isCall()) {
				continue;
			}
			for (Reference ref : ins.getReferencesFrom()) {
				if (ref.getReferenceType().isCall()) {
					out.add(ref.getToAddress());
				}
			}
		}
		return new ArrayList<Address>(out);
	}

	/**
	 * Addresses of calls and jumps that target {@code entry}, scanned as raw
	 * bytes because the caller may not be disassembled yet.
	 * LCALL is 0xEF and LJMP is 0xE7, each followed by a signed 16-bit
	 * displacement from the next instruction (MCS96 jmpdest16).
	 * SCALL is opcode field 5 and SJMP is opcode field 4 in a 16-bit word
	 * (op16 at bits 3-7). The low 11 bits are a signed displacement from the
	 * next instruction (MCS96 jmpdest11).
	 */
	private List<Address> callersOf(Address entry) throws Exception {
		List<Address> out = new ArrayList<Address>();
		MemoryBlock block = currentProgram.getMemory().getBlock(toAddr(0x200));
		if (block == null) {
			return out;
		}
		byte[] data = new byte[(int) block.getSize()];
		block.getBytes(block.getStart(), data);
		int base = (int) block.getStart().getOffset();
		long want = entry.getOffset();
		for (int i = 0; i + 2 < data.length; i++) {
			int op = data[i] & 0xff;
			long target = -1;
			if ((op == 0xef || op == 0xe7) && i + 3 <= data.length) {
				int disp = (data[i + 1] & 0xff) | ((data[i + 2] & 0xff) << 8);
				if (disp >= 0x8000) {
					disp -= 0x10000;
				}
				target = (base + i + 3 + disp) & 0xffff;
			} else {
				int word = (data[i] & 0xff) | ((data[i + 1] & 0xff) << 8);
				int kind = (word >> 3) & 0x1f;
				if (kind == 4 || kind == 5) {
					int hi = word & 7;
					if (hi >= 4) {
						hi -= 8;
					}
					int disp = (hi << 8) | ((word >> 8) & 0xff);
					target = (base + i + 2 + disp) & 0xffff;
				}
			}
			if (target == want) {
				out.add(toAddr(base + i));
			}
		}
		return out;
	}

	private int count(Function fn) {
		int n = 0;
		for (Instruction ins : currentProgram.getListing().getInstructions(fn.getBody(), true)) {
			n++;
		}
		return n;
	}
}
