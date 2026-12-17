// Read-only localhost view of the open program.
// Writes port and token to m5-bridge.json in the project directory. Run again to restart.
// Headless: serves currentProgram until GET /stop.
// Send the token as the X-Token header or as ?token=. Paths are listed by GET /.
// @category M5
// @menupath Tools.M5.Start Agent Bridge

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.CodeViewerService;
import ghidra.app.services.ProgramManager;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.Msg;
import ghidra.util.Swing;
import ghidra.util.task.TaskMonitor;

public class M5BridgeScript extends GhidraScript {

	private static final String KEY = "m5.bridge";

	private PluginTool tool;
	private Program headlessProgram;
	private String token;
	private final CountDownLatch stopped = new CountDownLatch(1);

	@Override
	protected void run() throws Exception {
		if (shutdown()) {
			println("bridge: stopped previous instance");
		}
		tool = state.getTool();
		headlessProgram = currentProgram;
		byte[] raw = new byte[16];
		new SecureRandom().nextBytes(raw);
		token = HexFormat.of().formatHex(raw);

		HttpServer server =
			HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		server.createContext("/", this::handle);
		server.setExecutor(Executors.newSingleThreadExecutor(r -> {
			Thread thread = new Thread(r, KEY);
			thread.setDaemon(true);
			return thread;
		}));
		server.start();
		System.getProperties().put(KEY, server);

		File info = new File(state.getProject().getProjectLocator().getLocation(), "m5-bridge.json");
		int port = server.getAddress().getPort();
		Files.writeString(info.toPath(),
			String.format("{\"port\": %d, \"token\": \"%s\"}%n", port, token));
		println("bridge: http://127.0.0.1:" + port + "/ (token in " + info + ")");
		if (tool == null) {
			stopped.await();
		}
	}

	private void handle(HttpExchange ex) throws IOException {
		Map<String, String> query = query(ex.getRequestURI().getRawQuery());
		String got = ex.getRequestHeaders().getFirst("X-Token");
		int code = 200;
		String body;
		try {
			if (!token.equals(got != null ? got : query.get("token"))) {
				code = 403;
				body = "bad token\n";
			}
			else {
				body = dispatch(ex.getRequestURI().getPath(), query);
			}
		}
		catch (Exception e) {
			code = 400;
			body = e + "\n";
		}
		byte[] out = body.getBytes(StandardCharsets.UTF_8);
		ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
		ex.sendResponseHeaders(code, out.length);
		try (OutputStream os = ex.getResponseBody()) {
			os.write(out);
		}
	}

	private String dispatch(String path, Map<String, String> query) throws Exception {
		if (path.equals("/stop")) {
			new Thread(this::stop).start();
			return "stopping\n";
		}
		Program program = tool == null ? headlessProgram
			: tool.getService(ProgramManager.class).getCurrentProgram();
		if (program == null) {
			return "no program open\n";
		}
		StringBuilder sb = new StringBuilder();
		switch (path) {
			case "/program" -> sb.append(String.format("%s %s %s %s-%s functions=%d%n",
				program.getName(), program.getLanguageID(), program.getCompilerSpec().getCompilerSpecID(),
				program.getMinAddress(), program.getMaxAddress(),
				program.getFunctionManager().getFunctionCount()));
			case "/location" -> location(program, sb);
			case "/blocks" -> {
				for (MemoryBlock block : program.getMemory().getBlocks()) {
					sb.append(String.format("%-14s %s-%s %s%s%s %s%n", block.getName(),
						block.getStart(), block.getEnd(), block.isRead() ? "r" : "-",
						block.isWrite() ? "w" : "-", block.isExecute() ? "x" : "-", block.getType()));
				}
			}
			case "/bytes" -> {
				byte[] buf = new byte[Integer.decode(query.getOrDefault("len", "64"))];
				int n = program.getMemory().getBytes(addr(program, query), buf);
				sb.append(HexFormat.ofDelimiter(" ").formatHex(buf, 0, n)).append('\n');
			}
			case "/listing" -> {
				int count = Integer.decode(query.getOrDefault("count", "40"));
				for (CodeUnit unit : program.getListing().getCodeUnits(addr(program, query), true)) {
					if (count-- <= 0) {
						break;
					}
					Symbol symbol = program.getSymbolTable().getPrimarySymbol(unit.getAddress());
					if (symbol != null) {
						sb.append(symbol.getName()).append(":\n");
					}
					sb.append(String.format("  %s  %-12s %s", unit.getAddress(),
						HexFormat.of().formatHex(unit.getBytes()), unit));
					String sep = "  ; ";
					for (Reference ref : unit.getReferencesFrom()) {
						if (ref.isMemoryReference()) {
							Symbol target = program.getSymbolTable().getPrimarySymbol(ref.getToAddress());
							sb.append(sep).append(target != null ? target.getName() : ref.getToAddress().toString());
							sep = ", ";
						}
					}
					sb.append('\n');
				}
			}
			case "/function" -> {
				Function function = function(program, query);
				sb.append(function.getName()).append(" entry=").append(function.getEntryPoint())
					.append('\n');
				for (AddressRange range : function.getBody()) {
					sb.append("  ").append(range).append('\n');
				}
			}
			case "/decompile" -> {
				DecompInterface decompiler = new DecompInterface();
				try {
					decompiler.openProgram(program);
					DecompileResults result = decompiler.decompileFunction(function(program, query),
						60, TaskMonitor.DUMMY);
					sb.append(result.decompileCompleted() ? result.getDecompiledFunction().getC()
						: "decompile failed: " + result.getErrorMessage() + "\n");
				}
				finally {
					decompiler.dispose();
				}
			}
			case "/xrefs" -> {
				Address at = addr(program, query);
				for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
					sb.append("to   ").append(ref.getFromAddress()).append(' ')
						.append(ref.getReferenceType()).append('\n');
				}
				for (Reference ref : program.getReferenceManager().getReferencesFrom(at)) {
					sb.append("from ").append(ref.getToAddress()).append(' ')
						.append(ref.getReferenceType()).append('\n');
				}
			}
			case "/symbols" -> {
				int limit = Integer.decode(query.getOrDefault("limit", "200"));
				for (Symbol symbol : program.getSymbolTable()
						.getSymbolIterator("*" + query.getOrDefault("q", "") + "*", false)) {
					if (limit-- <= 0) {
						break;
					}
					sb.append(symbol.getAddress()).append(' ').append(symbol.getName()).append('\n');
				}
			}
			default -> sb.append("endpoints: /program /location /blocks /bytes?addr&len "
				+ "/listing?addr&count /function?addr /decompile?addr /xrefs?addr "
				+ "/symbols?q&limit /stop\n");
		}
		return sb.toString();
	}

	private void location(Program program, StringBuilder sb) {
		if (tool == null) {
			sb.append("headless: no GUI location\n");
			return;
		}
		CodeViewerService viewer = tool.getService(CodeViewerService.class);
		ProgramLocation loc = Swing.runNow(viewer::getCurrentLocation);
		ProgramSelection sel = Swing.runNow(viewer::getCurrentSelection);
		if (loc != null) {
			Function function = program.getFunctionManager().getFunctionContaining(loc.getAddress());
			sb.append(loc.getAddress()).append(function != null ? " in " + function.getName() : "")
				.append('\n');
		}
		if (sel != null) {
			for (AddressRange range : sel) {
				sb.append("selected ").append(range).append('\n');
			}
		}
	}

	private static Address addr(Program program, Map<String, String> query) {
		String text = query.get("addr");
		Address address = text == null ? null
			: program.getAddressFactory().getAddress(text.replaceFirst("^0x", ""));
		if (address == null) {
			throw new IllegalArgumentException("bad or missing addr");
		}
		return address;
	}

	private static Function function(Program program, Map<String, String> query) {
		Function function = program.getFunctionManager().getFunctionContaining(addr(program, query));
		if (function == null) {
			throw new IllegalArgumentException("no function at " + query.get("addr"));
		}
		return function;
	}

	private static Map<String, String> query(String raw) {
		Map<String, String> out = new HashMap<>();
		if (raw != null) {
			for (String pair : raw.split("&")) {
				String[] parts = pair.split("=", 2);
				out.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
					parts.length > 1 ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "");
			}
		}
		return out;
	}

	private void stop() {
		shutdown();
		Msg.info(this, "bridge: stopped");
		stopped.countDown();
	}

	/** Stops the running bridge, if any, letting in-flight responses finish (up to 1 s). */
	private static boolean shutdown() {
		if (!(System.getProperties().remove(KEY) instanceof HttpServer server)) {
			return false;
		}
		server.stop(1);
		((ExecutorService) server.getExecutor()).shutdown();
		return true;
	}
}
