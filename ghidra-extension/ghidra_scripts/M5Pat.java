// Search the loaded bank for a byte pattern. "??" or "XX" is a wildcard
// byte, and a single nibble may be X. One argument: the pattern, hex,
// spaces allowed. One line per hit: CPU address.
// @category M5
import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;

public class M5Pat extends GhidraScript {

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length != 1) {
			println("usage: pattern");
			return;
		}
		String hex = getScriptArgs()[0].replace(" ", "").replace("?", "X").toUpperCase();
		if (hex.length() == 0 || hex.length() % 2 != 0) {
			println("pattern length");
			return;
		}
		int n = hex.length() / 2;
		byte[] pat = new byte[n];
		byte[] mask = new byte[n];
		for (int i = 0; i < n; i++) {
			int hi = nibble(hex.charAt(i * 2));
			int lo = nibble(hex.charAt(i * 2 + 1));
			if (hi < -1 || lo < -1) {
				println("pattern byte " + hex.substring(i * 2, i * 2 + 2));
				return;
			}
			if (hi >= 0) {
				pat[i] |= (byte) (hi << 4);
				mask[i] |= (byte) 0xf0;
			}
			if (lo >= 0) {
				pat[i] |= (byte) lo;
				mask[i] |= (byte) 0x0f;
			}
		}
		int hits = 0;
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			if (!block.isInitialized() || block.getSize() > Integer.MAX_VALUE) {
				continue;
			}
			byte[] img = new byte[(int) block.getSize()];
			block.getBytes(block.getStart(), img);
			long base = block.getStart().getOffset();
			for (int i = 0; i + n <= img.length && !monitor.isCancelled(); i++) {
				boolean ok = true;
				for (int j = 0; j < n; j++) {
					if ((img[i + j] & mask[j]) != (pat[j] & mask[j])) {
						ok = false;
						break;
					}
				}
				if (ok) {
					println(String.format("%04X", base + i));
					hits++;
				}
			}
		}
		println("hits " + hits);
	}

	private static int nibble(char c) {
		if (c == 'X') {
			return -1;
		}
		if (c >= '0' && c <= '9') {
			return c - '0';
		}
		if (c >= 'A' && c <= 'F') {
			return c - 'A' + 10;
		}
		return -2;
	}
}
