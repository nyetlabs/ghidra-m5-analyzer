package m5ghidra.plugin;

import java.awt.BorderLayout;
import java.io.File;

import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.filechooser.FileNameExtensionFilter;

import docking.ActionContext;
import docking.ComponentProvider;
import docking.action.DockingAction;
import docking.action.MenuData;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

import m5ghidra.labels.M5LabelImporter;
import m5ghidra.program.M5Programmer;

/**
 * Tools &gt; M5 actions for the open MCS-96 program: layout report, vector
 * seed, and {@code m5labels} import.
 */
//@formatter:off
@PluginInfo(
	status = PluginStatus.STABLE,
	packageName = "M5",
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "Bosch M5.9.2 layout",
	description = "Seeds the 80C196 vector table, shows the ident and checksum word, and imports an m5labels TSV."
)
//@formatter:on
public class M5Plugin extends ProgramPlugin {

	private final LayoutProvider provider;

	/** Registers the M5 menu and the layout window. */
	public M5Plugin(PluginTool tool) {
		super(tool);
		provider = new LayoutProvider(this);
		tool.addComponentProvider(provider, false);
		action("Show Layout", new String[] {"Tools", "M5", "Show Layout"}, this::showLayout);
		action("Seed Vectors", new String[] {"Tools", "M5", "Seed Vectors"}, this::seed);
		action("Import Labels", new String[] {"Tools", "M5", "Import Labels..."}, this::importLabels);
	}

	private void action(String name, String[] menu, Runnable work) {
		DockingAction item = new DockingAction(name, getName()) {
			@Override
			public void actionPerformed(ActionContext context) {
				work.run();
			}

			@Override
			public boolean isEnabledForContext(ActionContext context) {
				Program program = getCurrentProgram();
				return program != null
					&& program.getLanguageID().getIdAsString().startsWith("MCS96");
			}
		};
		item.setMenuBarData(new MenuData(menu));
		item.markHelpUnnecessary();
		tool.addAction(item);
	}

	private void showLayout() {
		provider.refresh(getCurrentProgram());
		tool.showComponentProvider(provider, true);
	}

	private void seed() {
		Program program = getCurrentProgram();
		if (program == null) {
			return;
		}
		if (!M5Programmer.isLowBank(program)) {
			Msg.showInfo(this, provider.getComponent(), "M5",
				"No M5.9 or M3.8 ident at 0xBF06. Seed the low bank, not an upper window.");
			return;
		}
		MessageLog log = new MessageLog();
		modify(program, "M5 seed", () -> M5Programmer.seed(program, TaskMonitor.DUMMY, log));
		provider.refresh(program);
		Msg.showInfo(this, provider.getComponent(), "M5", log.toString());
	}

	private void importLabels() {
		Program program = getCurrentProgram();
		if (program == null) {
			return;
		}
		JFileChooser chooser = new JFileChooser();
		chooser.setFileFilter(new FileNameExtensionFilter("Label TSV", "tsv", "txt"));
		if (chooser.showOpenDialog(provider.getComponent()) != JFileChooser.APPROVE_OPTION) {
			return;
		}
		File file = chooser.getSelectedFile();
		modify(program, "M5 import labels", () -> {
			M5LabelImporter.Result result = M5LabelImporter.apply(program, file, TaskMonitor.DUMMY);
			Msg.showInfo(M5Plugin.this, provider.getComponent(), "M5",
				String.format("labels %d typed %d skipped %d refs %d",
					result.labels(), result.typed(), result.skipped(), result.refs()));
		});
		provider.refresh(program);
	}

	private void modify(Program program, String name, Work work) {
		int transaction = program.startTransaction(name);
		boolean ok = false;
		try {
			work.run();
			ok = true;
		}
		catch (Exception e) {
			Msg.showError(this, provider.getComponent(), "M5", e.getMessage(), e);
		}
		finally {
			program.endTransaction(transaction, ok);
		}
	}

	@FunctionalInterface
	private interface Work {
		void run() throws Exception;
	}

	private static final class LayoutProvider extends ComponentProvider {

		private final JTextArea text = new JTextArea();
		private final JPanel panel = new JPanel(new BorderLayout());

		LayoutProvider(M5Plugin plugin) {
			super(plugin.getTool(), "M5", plugin.getName());
			text.setEditable(false);
			panel.add(new JScrollPane(text), BorderLayout.CENTER);
		}

		void refresh(Program program) {
			text.setText(program == null ? "" : M5Programmer.report(program));
			text.setCaretPosition(0);
		}

		@Override
		public JComponent getComponent() {
			return panel;
		}
	}
}
