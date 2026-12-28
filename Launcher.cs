using System;
using System.IO;
using System.Reflection;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

[assembly: AssemblyTitle("Hemaframe")]
[assembly: AssemblyVersion("0.3.0.0")]
class Desktop : Form {
    readonly WebView2 view = new WebView2();
    readonly bool test;
    public Desktop(bool runTest) {
        test = runTest;
        Text = "Hemaframe";
        Width = 1380; Height = 940;
        MinimumSize = new System.Drawing.Size(800, 600);
        StartPosition = FormStartPosition.CenterScreen;
        view.Dock = DockStyle.Fill;
        Controls.Add(view);
        Shown += Start;
    }
    void Fail(Exception error) {
        Environment.ExitCode = 2;
        if (!test) MessageBox.Show("Check that the WebView2 Runtime is installed and all ZIP files were extracted.\n" + error.Message, Text);
        Close();
    }
    async void Start(object sender, EventArgs args) {
        try {
            string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Hemaframe", test ? "TestView" : "DesktopView");
            var env = await CoreWebView2Environment.CreateAsync(null, folder);
            await view.EnsureCoreWebView2Async(env);
            var core = view.CoreWebView2;
            core.Settings.AreHostObjectsAllowed = false;
            core.Settings.IsWebMessageEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.NewWindowRequested += (s,e) => e.Handled = true;
            core.PermissionRequested += (s,e) => e.State = CoreWebView2PermissionState.Deny;
            bool initial = true;
            core.NavigationStarting += (s,e) => {
                e.Cancel = !initial || (e.Uri != "about:blank" && !e.Uri.StartsWith("data:text/html",StringComparison.OrdinalIgnoreCase));
                initial = false;
            };
            core.NavigationCompleted += async (s,e) => {
                try {
                    if (!e.IsSuccess && e.WebErrorStatus == CoreWebView2WebErrorStatus.OperationCanceled && !test) return;
                    if (!e.IsSuccess) throw new Exception(e.WebErrorStatus.ToString());
                    if (!test) return;
                    var ok = await core.ExecuteScriptAsync("(()=>{if(all.length!==8)return false;$('newOnly').click();if(filtered.length!==6)return false;$('changes').querySelector('[data-frame=\"6\"]').click();$('fields').children[2].click();return selected.id===6 && $('hex').querySelectorAll('mark').length===4})()");
                    Environment.ExitCode = ok == "true" ? 0 : 3;
                    Close();
                } catch(Exception error) { Fail(error); }
            };
            using(var reader = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("viewer"))) core.NavigateToString(reader.ReadToEnd());
        } catch(Exception error) { Fail(error); }
    }
    [STAThread]
    static void Main(string[] args) {
        bool test = args.Length == 1 && args[0] == "--self-test";
        Environment.ExitCode = test ? 1 : 0;
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        if(args.Length==4 && args[0]=="--workbench-test"){
            Environment.ExitCode=1;
            var bench=new Workbench();bench.Shown+=(s,e)=>bench.Acceptance(args);Application.Run(bench);return;
        }
        if(test)Application.Run(new Desktop(true));else Application.Run(new Workbench());
    }
}