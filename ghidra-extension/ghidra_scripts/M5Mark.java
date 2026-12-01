// Label an address, or set a plate comment on the function that contains it.
//   label ADDR NAME
//   plate ADDR words of the comment
// @category M5
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class M5Mark extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] arg = getScriptArgs();
		if (arg.length < 3) {
			println("usage: label ADDR NAME | plate ADDR text");
			return;
		}
		Address addr = toAddr(M5Script.address(arg[1]));
		if ("label".equals(arg[0])) {
			label(addr, arg[2]);
			return;
		}
		if ("plate".equals(arg[0])) {
			StringBuilder text = new StringBuilder();
			for (int i = 2; i < arg.length; i++) {
				if (i > 2) {
					text.append(' ');
				}
				text.append(arg[i]);
			}
			Function fn = getFunctionContaining(addr);
			if (fn == null) {
				println("no function " + addr);
				return;
			}
			setPlateComment(fn.getEntryPoint(), text.toString());
			println("plate " + fn.getEntryPoint() + " " + fn.getName());
			return;
		}
		println("bad " + arg[0]);
	}

	private void label(Address addr, String name) throws Exception {
		if (!currentProgram.getMemory().contains(addr)) {
			println("outside " + name);
			return;
		}
		SymbolTable symbols = currentProgram.getSymbolTable();
		Symbol symbol = symbols.getSymbol(name, addr, null);
		if (symbol == null) {
			symbol = symbols.createLabel(addr, name, SourceType.USER_DEFINED);
		}
		symbol.setPrimary();
		println("label " + addr + " " + name);
	}
}
