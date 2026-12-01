// Shared helpers for the M5 headless scripts.
// @category M5

/**
 * Address and byte formatting used by the other scripts in this directory.
 * Headless compiles every script in the script path, so this class is visible
 * to them without a package.
 */
public final class M5Script {

	private M5Script() {
	}

	/** Accepts 2080, 0x2080, and 0X2080. */
	public static long address(String text) {
		String hex = text;
		if (!hex.startsWith("0x") && !hex.startsWith("0X")) {
			hex = "0x" + hex;
		}
		return Long.decode(hex);
	}

	public static String hex(byte[] raw, int off, int len) {
		StringBuilder out = new StringBuilder();
		for (int i = 0; i < len; i++) {
			if (i > 0) {
				out.append(' ');
			}
			out.append(String.format("%02X", raw[off + i] & 0xff));
		}
		return out.toString();
	}

	/** One decompiled function, Unix newlines, no trailing spaces or blank lines. */
	public static String cText(String image, String entry, String name, String body) {
		String text = "/* " + image + " " + entry + " " + name + " */\n"
			+ body.replace("\r\n", "\n").replace('\r', '\n');
		StringBuilder out = new StringBuilder();
		for (String line : text.split("\n", -1)) {
			int end = line.length();
			while (end > 0 && line.charAt(end - 1) == ' ') {
				end--;
			}
			out.append(line, 0, end).append('\n');
		}
		while (out.length() > 1 && out.charAt(out.length() - 1) == '\n'
				&& out.charAt(out.length() - 2) == '\n') {
			out.setLength(out.length() - 1);
		}
		return out.toString();
	}

	public static String cFileName(String functionName) {
		return functionName.replaceAll("[^A-Za-z0-9._-]", "_") + ".c";
	}
}
