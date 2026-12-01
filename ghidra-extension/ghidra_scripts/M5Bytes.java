// Print bytes at a CPU address. The address need not be code.
// Args: address [length]. Length defaults to 16.
// @category M5
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class M5Bytes extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1 || args.length > 2) {
			println("usage: address [length]");
			return;
		}
		long addr = M5Script.address(args[0]);
		int length = args.length == 2 ? Integer.decode(args[1]) : 16;
		if (length < 1 || length > 4096) {
			println("length");
			return;
		}
		Address at = toAddr(addr);
		byte[] raw = new byte[length];
		currentProgram.getMemory().getBytes(at, raw);
		println(String.format("%04X %s", addr, M5Script.hex(raw, 0, raw.length)));
	}
}
