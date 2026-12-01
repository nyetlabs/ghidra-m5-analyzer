package m5ghidra.image;

/**
 * 80C196KB interrupt slots used by M5.9.2. The handler name is applied at the
 * target, the slot name at the vector word. Reset lives at {@code 0x2080} and
 * is code, so it is not in this table. Keep in step with {@code m5tools.layout}.
 */
public final class M5Vectors {

	/** One interrupt slot. */
	public record Slot(int address, String slot, String handler) {
	}

	public static final Slot[] SLOTS = {
		new Slot(0x2000, "VEC_TimerOverflow", "VECTOR_TimerOverflow"),
		new Slot(0x2002, "VEC_ADComplete", "VECTOR_ADComplete"),
		new Slot(0x2004, "VEC_HSIData", "VECTOR_HSIData"),
		new Slot(0x2006, "VEC_HSO", "VECTOR_HSO"),
		new Slot(0x2008, "VEC_HSI0", "VECTOR_HSI0"),
		new Slot(0x200A, "VEC_SoftwareTimer", "VECTOR_SoftwareTimer"),
		new Slot(0x200C, "VEC_SerialPort", "VECTOR_SerialPort"),
		new Slot(0x200E, "VEC_ExtInt", "VECTOR_ExtInt"),
		new Slot(0x2010, "VEC_Trap", "VECTOR_Trap"),
		new Slot(0x2012, "VEC_UnimplementedOpcode", "VECTOR_UnimplementedOpcode"),
		new Slot(0x2030, "VEC_Transmit", "VECTOR_Transmit"),
		new Slot(0x2032, "VEC_Receive", "VECTOR_Receive"),
		new Slot(0x2034, "VEC_HSIFIFO4", "VECTOR_HSIFIFO4"),
		new Slot(0x2036, "VEC_Timer2Capture", "VECTOR_Timer2Capture"),
		new Slot(0x2038, "VEC_Timer2Overflow", "VECTOR_Timer2Overflow"),
		new Slot(0x203A, "VEC_ExtInt1", "VECTOR_ExtInt1"),
		new Slot(0x203C, "VEC_HSIFIFOFull", "VECTOR_HSIFIFOFull"),
		new Slot(0x203E, "VEC_NMI", "VECTOR_NMI"),
	};

	public static final int RESET = 0x2080;
	public static final String RESET_HANDLER = "VECTOR_Reset";
	public static final int CCB = 0x2018;

	private M5Vectors() {
	}
}
