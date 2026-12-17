package m5ghidra.analyzer;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import m5ghidra.needles.M5Needles;
import m5ghidra.program.M5Programmer;

/**
 * On a low bank, labels the vector table, startup, configuration byte,
 * checksum word, erased hole, and ident string. A low bank is one whose
 * ident block at {@code 0xBF06} contains M5.9 or M3.8. Upper banks reuse
 * those CPU addresses and skip that labeling. Every MCS-96 program,
 * including upper banks, is searched for the needles in {@code m5-core.yaml}.
 */
public class M5PatternAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M5 Layout";

	public M5PatternAnalyzer() {
		super(NAME, "Labels the M5.9.2 vector table, startup, and checksum word",
			AnalyzerType.BYTE_ANALYZER);
		// Auto-analysis types the image first. Seeding earlier does not leave
		// 0x2080 as code.
		setPriority(AnalysisPriority.LOW_PRIORITY);
		setSupportsOneTimeAnalysis();
		setDefaultEnablement(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return program.getLanguageID().getIdAsString().startsWith("MCS96");
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int handlers = 0;
		if (M5Programmer.isLowBank(program)) {
			handlers = M5Programmer.seed(program, monitor, log);
		}
		else {
			log.appendMsg(NAME, "No M5.9 or M3.8 ident at 0xBF06; vector seed skipped");
		}
		int needles = M5Needles.apply(program, monitor, log);
		String version = getClass().getPackage().getImplementationVersion();
		String line = "M5 layout, " + handlers + " handler(s), " + needles
			+ " needle(s) (M5Ghidra " + (version != null ? version : "dev") + ")";
		log.appendMsg(NAME, line);
		Msg.info(this, line);
		return true;
	}
}
