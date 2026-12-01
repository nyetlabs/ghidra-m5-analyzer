// Rename functions and write their C, plus one level of calls, jumps, and callers.
// Args: outdir addr=Name ...
// @category M5
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class M5NameC extends GhidraScript {

	@Override
	public void run() throws Exception {
		if (getScriptArgs().length < 2) {
			println("usage: outdir addr=Name ...");
			return;
		}
		File outdir = new File(getScriptArgs()[0]);
		Files.createDirectories(outdir.toPath());
		Set<Function> roots = new LinkedHashSet<Function>();
		for (int i = 1; i < getScriptArgs().length; i++) {
			String arg = getScriptArgs()[i];
			int eq = arg.indexOf('=');
			if (eq < 0) {
				println("bad " + arg);
				continue;
			}
			Address addr = toAddr(M5Script.address(arg.substring(0, eq)));
			Function fn = getFunctionAt(addr);
			if (fn == null) {
				println("no function " + addr);
				continue;
			}
			fn.setName(arg.substring(eq + 1), SourceType.USER_DEFINED);
			roots.add(fn);
			println("named " + addr + " " + fn.getName());
		}
		Set<Function> all = new LinkedHashSet<Function>(roots);
		for (Function root : roots) {
			for (Instruction ins : currentProgram.getListing().getInstructions(root.getBody(), true)) {
				if (!ins.getFlowType().isCall() && !ins.getFlowType().isJump()) {
					continue;
				}
				for (Reference ref : ins.getReferencesFrom()) {
					Function dest = getFunctionContaining(ref.getToAddress());
					if (dest != null) {
						all.add(dest);
					}
				}
			}
			for (Reference ref : getReferencesTo(root.getEntryPoint())) {
				Function caller = getFunctionContaining(ref.getFromAddress());
				if (caller != null) {
					all.add(caller);
				}
			}
		}
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		String image = currentProgram.getName().replaceFirst("\\.bin$", "");
		int files = 0;
		for (Function fn : all) {
			monitor.checkCancelled();
			DecompileResults res = decompiler.decompileFunction(fn, 60, monitor);
			String body = res.decompileCompleted() && res.getDecompiledFunction() != null
				? res.getDecompiledFunction().getC()
				: "/* decompile failed: " + res.getErrorMessage() + " */\n";
			File dest = new File(outdir, M5Script.cFileName(fn.getName()));
			Files.writeString(dest.toPath(),
				M5Script.cText(image, fn.getEntryPoint().toString(), fn.getName(), body),
				StandardCharsets.UTF_8);
			files++;
		}
		decompiler.dispose();
		println("c-files " + files);
	}
}
