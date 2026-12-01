package m5ghidra.image;

/**
 * Addresses for one M5.9.2 bank. The byte sum itself lives in
 * {@code m5tools.layout}, which is what {@code m5probe} runs.
 */
public final class M5Image {

	public static final int BANK = 0x10000;
	public static final int FLASH_BASE = 0x200;
	public static final int SIZE_128K = 0x20000;
	public static final int SIZE_256K = 0x40000;
	public static final int SUMMARY = 0xBF00;
	public static final int IDENT = 0xBF06;
	public static final int IDENT_END = 0xBF7A;
	public static final int HOLE_400 = 0x400;

	private M5Image() {
	}

	/** True when an ident block names M5.9 or M3.8. 8D0907558E stores M3.82. */
	public static boolean family(String identBlock) {
		return identBlock.contains("M5.9") || identBlock.contains("M3.8");
	}
}
