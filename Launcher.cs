using System;
using System.IO;
using System.Diagnostics;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("PacketFolio offline viewer")]
[assembly: AssemblyVersion("0.1.0.0")]
class Launcher {
    [STAThread]
    static int Main(string[] args) {
        try {
            bool test = args.Length == 1 && args[0] == "--extract-only";
            string folder = Path.Combine(test ? Path.GetTempPath() : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PacketFolio", "0.1.0");
            Directory.CreateDirectory(folder);
            string file = Path.Combine(folder, "PacketFolio.html");
            using (Stream source = Assembly.GetExecutingAssembly().GetManifestResourceStream("viewer"))
            using (FileStream output = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.None)) {
                source.CopyTo(output);
            }
            if (!test) Process.Start(new ProcessStartInfo(file) { UseShellExecute = true });
            return 0;
        } catch (Exception ex) {
            if (args.Length == 0) MessageBox.Show(ex.Message + "\nTry the standalone HTML download instead.", "PacketFolio");
            return 1;
        }
    }
}
