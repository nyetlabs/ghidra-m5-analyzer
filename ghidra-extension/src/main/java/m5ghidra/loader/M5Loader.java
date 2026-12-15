package m5ghidra.loader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.LoaderTier;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;

import m5ghidra.image.M5Image;

/**
 * Loads one 64KB window of an M5.9.2 image at CPU {@code 0x200}. Bytes
 * {@code 0x000}-{@code 0x1FF} are the internal register file and are left out.
 * File offset {@code bank * 64KB + 0x200} is CPU {@code 0x200}.
 */
public class M5Loader extends AbstractProgramWrapperLoader {

	public static final String LOADER_NAME = "M5.9.2";
	public static final String BANK_OPTION = "Bank";

	@Override
	public String getName() {
		return LOADER_NAME;
	}

	@Override
	public LoaderTier getTier() {
		return LoaderTier.SPECIALIZED_TARGET_LOADER;
	}

	@Override
	public int getTierPriority() {
		return 50;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		if (!isImage(provider)) {
			return List.of();
		}
		return List.of(new LoadSpec(this, 0,
			new LanguageCompilerSpecPair("MCS96:LE:16:default", "default"), true));
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		int bank = bank(settings.options());
		long fileOff = (long) bank * M5Image.BANK + M5Image.FLASH_BASE;
		int length = M5Image.BANK - M5Image.FLASH_BASE;
		byte[] data = settings.provider().readBytes(fileOff, length);
		Address start = program.getAddressFactory().getDefaultAddressSpace()
			.getAddress(M5Image.FLASH_BASE);
		try {
			MemoryBlock block = program.getMemory().createInitializedBlock("bank" + bank, start,
				new ByteArrayInputStream(data), data.length, settings.monitor(), false);
			block.setRead(true);
			block.setWrite(false);
			block.setExecute(true);
			block.setComment(String.format(
				"M5.9.2 bank %d, file 0x%X-0x%X at CPU 0x200. Register file 0x000-0x1FF is internal.",
				bank, fileOff, fileOff + length - 1));
		}
		catch (Exception e) {
			throw new IOException("M5 bank " + bank + ": " + e.getMessage(), e);
		}
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean isLoadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = super.getDefaultOptions(provider, loadSpec, domainObject,
			isLoadIntoProgram, mirrorFsLayout);
		options.add(bankOption());
		return options;
	}

	/**
	 * Headless matches {@link Option#getArg()} against the full
	 * {@code -loader-Bank} token. Ghidra 12.2 only parses that value on an
	 * {@code IntegerOption}. 12.1 still parses it on {@link Option}.
	 */
	private static Option bankOption() {
		String arg = "-loader-" + BANK_OPTION;
		String help = "64KB window. Bank 0 holds the vectors and the ident.";
		Method factory;
		try {
			factory = Option.class.getMethod("newInteger", String.class);
		}
		catch (NoSuchMethodException e) {
			return legacyBankOption(arg, help);
		}
		try {
			Object builder = factory.invoke(null, BANK_OPTION);
			Class<?> type = builder.getClass();
			type.getMethod("value", Object.class).invoke(builder, Integer.valueOf(0));
			type.getMethod("commandLineArgument", String.class).invoke(builder, arg);
			type.getMethod("group", String.class).invoke(builder, "M5");
			type.getMethod("description", String.class).invoke(builder, help);
			return (Option) type.getMethod("build").invoke(builder);
		}
		catch (ReflectiveOperationException e) {
			throw new IllegalStateException("M5 bank option", e);
		}
	}

	@SuppressWarnings("removal")
	private static Option legacyBankOption(String arg, String help) {
		return new Option(BANK_OPTION, Integer.class, Integer.valueOf(0), arg, "M5", help, false);
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		int bank = bank(options);
		if (bank < 0) {
			return "Bank must be >= 0";
		}
		long fileOff = (long) bank * M5Image.BANK + M5Image.FLASH_BASE;
		int length = M5Image.BANK - M5Image.FLASH_BASE;
		if (fileOff + length > provider.length()) {
			return "Bank " + bank + " is past the end of the file";
		}
		return super.validateOptions(provider, loadSpec, options, program);
	}

	private static boolean isImage(ByteProvider provider) throws IOException {
		long length = provider.length();
		if (length != M5Image.SIZE_128K && length != M5Image.SIZE_256K) {
			return false;
		}
		byte[] ident = provider.readBytes(M5Image.IDENT, M5Image.IDENT_END - M5Image.IDENT);
		return M5Image.family(new String(ident, java.nio.charset.StandardCharsets.US_ASCII));
	}

	private static int bank(List<Option> options) {
		if (options == null) {
			return 0;
		}
		for (Option option : options) {
			if (BANK_OPTION.equals(option.getName()) && option.getValue() instanceof Number) {
				return ((Number) option.getValue()).intValue();
			}
		}
		return 0;
	}
}
