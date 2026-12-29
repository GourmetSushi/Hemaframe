using System;
using System.IO;
using System.Text;
using System.Drawing;
using System.Diagnostics;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Windows.Forms;

// Desktop-only analysis. No bridge from page content to the OS.
sealed class Workbench : Form {
    readonly string home=AppDomain.CurrentDomain.BaseDirectory;
    readonly string engine=EnginePath();
    static string EnginePath(){
        var configured=Environment.GetEnvironmentVariable("HEMAFRAME_WIRESHARK");
        if(!String.IsNullOrEmpty(configured))return configured;
        var installed=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"Wireshark");
        if(File.Exists(Path.Combine(installed,"tshark.exe")))return installed;
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"HermesLab","Tools","Wireshark-5.0.1-x64");
    }
    readonly CheckBox compat=new CheckBox{Text="Use TShark",AutoSize=true,Margin=new Padding(8,7,6,0)};
    readonly TextBox filter=new TextBox{Width=350}, result=new TextBox{Multiline=true,ReadOnly=true,WordWrap=false,ScrollBars=ScrollBars.Both,Dock=DockStyle.Fill,Font=new Font("Consolas",10)};
    readonly NumericUpDown stream=new NumericUpDown{Maximum=100000000,Width=86}, adapter=new NumericUpDown{Minimum=1,Maximum=9999,Width=60};
    readonly Label status=new Label{Dock=DockStyle.Bottom,Height=34,Text="Choose a capture. Analysis uses a private temporary index. No traffic is recorded automatically.",AutoEllipsis=true};
    readonly FlowLayoutPanel tools=new FlowLayoutPanel{Dock=DockStyle.Top,Height=159,AutoScroll=true,Padding=new Padding(5)};
    readonly Button cancel=new Button{Text="Stop",Dock=DockStyle.Bottom,Enabled=false,Height=30};
    readonly List<long> pages=new List<long>();
    FileStream data, source;
    string path="",heading="";
    int page,rows;
    string nativeDraft="", sharkDraft=""; bool busy,exporting; volatile bool canceled;
    volatile Process child;
    void Add(string caption,Action action){var b=new Button{Text=caption,AutoSize=true};b.Click+=(s,e)=>{try{action();}catch(Exception ex){status.Text=ex.Message;}};tools.Controls.Add(b);}
    void LabelFor(string name){tools.Controls.Add(new Label{Text=name,AutoSize=true,Margin=new Padding(6,8,1,0)});}
    public Workbench(){
        Text="Hemaframe  /  Analysis workbench";Width=1280;Height=800;MinimumSize=new Size(875,550);Font=new Font("Segoe UI",10);
        Controls.Add(result);Controls.Add(tools);Controls.Add(status);Controls.Add(cancel);
        Add("Open trace",()=>{using(var d=new OpenFileDialog{Filter="Captures|*.pcap;*.pcapng;*.cap|All files|*.*"})if(d.ShowDialog()==DialogResult.OK)Open(d.FileName);});
        Add("Blood index",()=>Go("index"));tools.Controls.Add(compat);LabelFor("Filter");tools.Controls.Add(filter);Add("Apply",()=>Go(compat.Checked?"filter":"native"));
        filter.KeyDown+=(s,e)=>{if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;Go(compat.Checked?"filter":"native");}};
        Add("Syntax",()=>MessageBox.Show(compat.Checked?"Wireshark display filters. Example: http.request && http.host == \"lab.example\"":"Blood: tcp, udp, dns, tls, http, dhcp, arp, icmp, icmpv6, ip, ipv6, tcp.flags.syn == 1, tcp.flags.reset == 1. Compare tcp.port, udp.port, tcp.stream, frame.number, frame.cap_len or ip.addr with ==. Combine with !, && and || (parentheses supported). Example: tcp.port == 80 && !http. Stream IDs are independent of TShark.","Filter reference"));
        LabelFor("TCP stream");tools.Controls.Add(stream);Add("Follow",async ()=>{await FollowStream(true);});
        compat.CheckedChanged+=(s,e)=>{
            if(compat.Checked){nativeDraft=filter.Text;filter.Text=sharkDraft;}
            else{sharkDraft=filter.Text;filter.Text=nativeDraft;}
            ResetData();status.Text="Filter restored. Press Enter to apply. Stream numbers are engine-specific.";
        };
        Add("Compare captures",()=>new Desktop(false).Show(this));
        Add("Export rows",async ()=>{
            if(data==null||rows==0||exporting)return;
            using(var d=new SaveFileDialog{Title="Save displayed rows (may include sensitive data) to a new file",Filter="Plain text|*.txt"})
                if(d.ShowDialog()==DialogResult.OK)await ExportRows(d.FileName);
        });
        Add("TShark registry",()=>Go("protocols"));Add("Interfaces",()=>Go("interfaces"));LabelFor("Adapter #");tools.Controls.Add(adapter);Add("Capture 15 s",RecordTrace);
        Add("Previous",()=>ShowPage(page-1));Add("Next",()=>ShowPage(page+1));
        Add("Show frame",Inspect);
        cancel.Click+=(s,e)=>Stop();FormClosing+=(s,e)=>{if(busy||exporting){e.Cancel=true;Stop();}else ResetData();};
    }
    static void Terminate(Process p){
        if(p==null)return;
        try{if(!p.HasExited)p.Kill();}
        catch(InvalidOperationException){}catch(System.ComponentModel.Win32Exception){}catch(NotSupportedException){}
    }
    void Stop(){canceled=true;Terminate(child);status.Text="Stopping. Waiting for process exit…";}
    void ResetData(){if(data!=null)data.Dispose();data=null;if(source!=null)source.Dispose();source=null;pages.Clear();rows=page=0;result.Clear();}
    public void Open(string file){ResetData();path=Path.GetFullPath(file);Text="Hemaframe  /  "+Path.GetFileName(path);filter.Clear();Go(compat.Checked?"filter":"native");}
    void RecordTrace(){
        using(var d=new SaveFileDialog{Filter="PCAPNG|*.pcapng",FileName="sample.pcapng"}){
            if(d.ShowDialog()!=DialogResult.OK)return;
            if(File.Exists(d.FileName)){status.Text="Choose a new file. Existing captures are not overwritten.";return;}
            if(MessageBox.Show("Record adapter #"+adapter.Value+" for up to 15 seconds or 10,000 frames (64 MiB stop threshold)? Only do this on an authorized network. Traffic may include sensitive contents.","Confirm capture",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes)Go("capture",d.FileName);
        }
    }
    void Inspect(){
        if(source==null||!heading.StartsWith("Frame\tOffset")){status.Text="Open the Blood index and click a frame row first.";return;}
        var r=result.Lines[result.GetLineFromCharIndex(result.SelectionStart)].Split('\t');long off;uint n;
        if(r.Length<3||!long.TryParse(r[1],out off)||!uint.TryParse(r[2],out n))return;
        byte[] bytes=new byte[(int)Math.Min(512U,n)];source.Position=off;int got=source.Read(bytes,0,bytes.Length);
        MessageBox.Show(BitConverter.ToString(bytes,0,got).Replace('-',' '),"Frame "+r[0]+" / first "+got+" captured bytes");
    }
    void ShowPage(int n){
        if(data==null||n<0||n>=pages.Count)return;
        page=n;data.Position=pages[n];var b=new StringBuilder(heading+"\r\n");
        using(var reader=new StreamReader(data,Encoding.UTF8,false,8192,true))for(int i=0;i<200;i++){var s=reader.ReadLine();if(s==null)break;b.AppendLine(s);}
        result.Text=b.ToString();status.Text=String.Format("{0:N0} lines  |  Page {1} of {2}  |  {3}",rows,page+1,pages.Count,Path.GetFileName(path));
    }
    static string Quote(string s){
        var b=new StringBuilder("\"");int slashes=0;
        foreach(char c in s){if(c=='\\'){slashes++;continue;}b.Append('\\',c=='"'?2*slashes+1:slashes);slashes=0;b.Append(c);}
        return b.Append('\\',slashes*2).Append('"').ToString();
    }
    string Tool(string file){
        string dir=file=="FrameIndex.exe"?home:engine;
        if(!Path.IsPathRooted(dir)||dir.StartsWith(@"\\")||!File.Exists(Path.Combine(dir,file)))throw new Exception("Missing "+file+". Extract all files or install Wireshark with TShark. Live capture also requires Npcap.");
        return Path.Combine(dir,file);
    }
    static IEnumerable<string> Lines(TextReader input){
        char[] block=new char[4096];int n;bool clipped=false;
        var line=new StringBuilder();
        while((n=input.Read(block,0,block.Length))>0){
            for(int i=0;i<n;i++){
                char c=block[i];
                if(c=='\n'){
                    yield return line.ToString()+(clipped?" [display clipped]":"");
                    line.Clear();clipped=false;
                }else if(c!='\r'){
                    if(line.Length<16384)line.Append(c=='\0'?' ':c);else clipped=true;
                }
            }
        }
        if(line.Length!=0)yield return line.ToString()+(clipped?" [display clipped]":"");
    }
    static string Drain(TextReader input){
        char[] block=new char[4096];var b=new StringBuilder();int n;
        while((n=input.Read(block,0,block.Length))>0)if(b.Length<4096)b.Append(block,0,Math.Min(n,4096-b.Length));
        return b.ToString();
    }
    void Run(string file,List<string> args,string capture=null,string replay=null){
        string bin=Tool(file);
        var start=new ProcessStartInfo(bin,string.Join(" ",args.ConvertAll(Quote))){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Path.GetDirectoryName(bin),RedirectStandardInput=replay!=null,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=Encoding.UTF8};
        using(var sink=capture==null?null:new FileStream(capture,FileMode.CreateNew,FileAccess.Write,FileShare.None))
        using(var p=new Process{StartInfo=start}){
            if(canceled)throw new OperationCanceledException();
            p.Start();child=p;
            try{
                var errors=Task.Run(()=>Drain(p.StandardError));
                if(canceled)throw new OperationCanceledException();
                if(replay!=null){
                    if(new FileInfo(replay).Length>65536)throw new IOException("Test fixture too large");
                    var bytes=File.ReadAllBytes(replay);
                    if(bytes.Length>4096)throw new Exception("Replay requires small test fixture");
                    p.StandardInput.BaseStream.Write(bytes,0,bytes.Length);p.StandardInput.Close();
                }
                if(sink!=null){
                    var block=new byte[65536];int n;
                    while((n=p.StandardOutput.BaseStream.Read(block,0,block.Length))>0){
                        if(canceled)throw new OperationCanceledException();
                        if(sink.Position+n>68*1024*1024)throw new Exception("Capture exceeded hard storage limit");
                        sink.Write(block,0,n);
                    }
                }else using(var output=new StreamWriter(data,new UTF8Encoding(false),65536,true)){
                    foreach(var line in Lines(p.StandardOutput)){
                        if(canceled)throw new OperationCanceledException();
                        if(rows%200==0){output.Flush();pages.Add(data.Position);}
                        if(data.Position>=2147352576L)throw new Exception("Temporary result exceeds 2 GiB limit. Narrow the filter.");
                        output.WriteLine(line);rows++;
                    }
                }
                p.WaitForExit();string error=errors.GetAwaiter().GetResult();
                if(canceled)throw new OperationCanceledException();
                if(file=="FrameIndex.exe" && p.ExitCode==3)throw new Exception("Invalid Blood filter. Click Syntax for examples or switch to TShark for the full language.");
                if(file=="FrameIndex.exe" && p.ExitCode==4)throw new Exception("Native preview limit reached. Use TShark for larger streams.");
                if(p.ExitCode!=0)throw new Exception(error.Length>0?error:"Index rejected invalid or unsupported capture. Use Display filter for Wireshark formats.");
            }finally{
                Terminate(p);
                if(!p.WaitForExit(5000))throw new Exception("Child process failed to stop. Check Task Manager.");
                child=null;
            }
        }
    }
    async Task<bool> FollowStream(bool show){
        if(busy||exporting||path=="") {status.Text="Open a trace first.";return false;}
        filter.Text="tcp.stream == "+stream.Value;
        if(!await Analyze(compat.Checked?"filter":"native")||rows==0)return false;
        var detail=new Workbench();detail.path=path;detail.stream.Value=stream.Value;detail.compat.Checked=compat.Checked;
        detail.Text="TCP stream "+stream.Value+" / "+Path.GetFileName(path);
        if(show)detail.Show(this);
        bool ok=await detail.Analyze(compat.Checked?"follow":"native-follow");
        if(!show){ok=ok&&detail.result.Text.Contains("GET /index")&&detail.result.Text.Contains("200 OK");detail.ResetData();detail.Dispose();}
        return ok;
    }
    async Task<bool> ExportRows(string target){
        if(busy||exporting||data==null)return false;
        exporting=true;canceled=false;cancel.Enabled=true;
        foreach(Control c in tools.Controls)c.Enabled=c.Text=="Previous"||c.Text=="Next";
        try{
            data.Flush();string spool=data.Name;
            IProgress<int> progress=new Progress<int>(p=>{if(exporting)status.Text="Exporting rows: "+p+"%";});
            await Task.Run(()=>{
                using(var input=new FileStream(spool,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
                using(var output=new FileStream(target,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                    var buffer=new byte[65536];int n,last=-1;
                    while((n=input.Read(buffer,0,buffer.Length))>0){
                        if(canceled)throw new OperationCanceledException();
                        output.Write(buffer,0,n);int pct=(int)(100L*input.Position/input.Length);
                        if(last!=pct){progress.Report(pct);last=pct;}
                    }
                }
            });status.Text="Exported "+rows+" rows.";return true;
        }catch(Exception e){status.Text="Export stopped. Check for partial output. "+e.Message;return false;}
        finally{exporting=false;cancel.Enabled=false;foreach(Control c in tools.Controls)c.Enabled=true;}
    }
    async void Go(string mode,string save=null){await Analyze(mode,save);}
    async Task<bool> Analyze(string mode,string save=null){
        if(busy||exporting)return false;busy=true;canceled=false;tools.Enabled=false;cancel.Enabled=true;
        try{
            ResetData();status.Text="Running "+mode+"…";
            var args=new List<string>();string file="tshark.exe";heading="";
            if(mode=="protocols"){args.AddRange(new[]{"-G","protocols"});heading="Registered protocols  /  Name, short name, filter key, flags";}
            else if(mode=="interfaces"){file="dumpcap.exe";args.Add("-D");heading="Adapters  /  Choose a number before capture";}
            else if(mode=="capture"){
                file="dumpcap.exe";if(File.Exists(save))throw new Exception("Destination already exists");
                args.AddRange(new[]{"-i",adapter.Value.ToString(),"-p","-a","duration:15","-a","filesize:65536","-c","10000","-w","-"});
            }else{
                if(path=="")throw new Exception("Open a trace first.");
                source=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
                if(mode=="native"||mode=="native-follow"){
                    file="FrameIndex.exe";args.Add(path);args.Add(mode=="native"?"--analyze":"--follow");args.Add(mode=="native"?filter.Text:stream.Value.ToString());
                    heading=mode=="native"?"Frame\tOffset\tBytes\tBlood\tStream\tEndpoints\tSummary":"Native Blood TCP  /  grouped by source, ASCII preview, not decrypted";
                }
                else if(mode=="index"){file="FrameIndex.exe";args.Add(path);heading="Frame\tOffset\tCaptured bytes   /   Click a row, then Show frame";}
                else{
                    args.AddRange(new[]{"-n","-r",path});
                    if(mode=="follow"){args.AddRange(new[]{"-q","-z","follow,tcp,ascii,"+stream.Value});heading="TCP stream  /  Reassembled ASCII preview, not decrypted";}
                    else{if(filter.Text.Trim()!="")args.AddRange(new[]{"-Y",filter.Text});
                        args.AddRange(new[]{"-T","fields","-E","occurrence=f"});
                        foreach(var f in new[]{"frame.number","frame.time_relative","frame.cap_len","_ws.col.Protocol","tcp.stream","_ws.col.Info"})args.AddRange(new[]{"-e",f});
                        heading="Frame\tTime (s)\tBytes\tProtocol\tTCP stream\tSummary";}
                }
            }
            data=new FileStream(Path.Combine(Path.GetTempPath(),Path.GetRandomFileName()),FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Read|FileShare.Delete,65536,FileOptions.DeleteOnClose);
            await Task.Run(()=>Run(file,args,mode=="capture"?save:null));
            if(mode=="capture"){path=save;Text="Hemaframe  /  "+Path.GetFileName(path);status.Text="Saved. Select Blood index or Apply to inspect the capture.";}
            else if(rows==0)status.Text="No results.";else ShowPage(0);
            return true;
        }catch(Exception e){ResetData();status.Text=canceled?"Stopped. Any partial capture stays on disk.":"Analysis failed.";result.Text=canceled?"":e.Message;return false;}
        finally{busy=false;tools.Enabled=true;cancel.Enabled=false;}
    }
    public async void Acceptance(string[] args){
        using(var report=new StreamWriter(new FileStream(args[3],FileMode.CreateNew,FileAccess.Write))){
            try{
                var big=new string('x',1048576);
                foreach(var s in Lines(new StringReader(big)))if(s.Length>16410 || !s.EndsWith("[display clipped]"))throw new Exception("output guard");
                if(Drain(new StringReader(big)).Length!=4096)throw new Exception("stderr guard");
                var pipe=args[3]+".pcapng";
                var opts=new List<string>{"-i","-","-p","-a","duration:15","-a","filesize:65536","-c","10000","-w","-"};
                Run("dumpcap.exe",opts,pipe,args[1]);
                try{Run("dumpcap.exe",opts,pipe,args[1]);throw new Exception("overwrite");}catch(IOException){}
                path=pipe;if(!await Analyze("index")||rows!=8)throw new Exception("pipe capture "+result.Text);
                path=args[2];var pending=Analyze("filter");Stop();if(await pending||child!=null)throw new Exception("cancel");
                report.WriteLine("GUARDS OK: output, capture, no overwrite, stop");
                path=args[2];if(!await Analyze("index")||rows!=131072)throw new Exception("index "+result.Text);
                ShowPage(pages.Count-1);if(!result.Text.Contains("131072\t136313880\t1024"))throw new Exception("last page");
                string export=args[3]+".txt";var copying=ExportRows(export);ShowPage(0);
                if(page!=0||!await copying||new FileInfo(export).Length!=data.Length||File.ReadAllLines(export).Length!=131072)throw new Exception("export "+status.Text);
                if(await ExportRows(export))throw new Exception("export overwrite");
                report.WriteLine("Large index: {0} frames / {1} pages",rows,pages.Count);
                filter.Text="frame.number == 131072";if(!await Analyze("filter")||rows!=1)throw new Exception("large filter "+result.Text);
                filter.Text="frame.number == 131072";if(!await Analyze("native")||rows!=1)throw new Exception("native large "+result.Text);
                path=args[1];filter.Text="tcp.port == 80 && http";
                if(!await Analyze("native")||rows!=2||!result.Text.Contains("HTTP\t0"))throw new Exception("native filter "+result.Text);
                if(!await Analyze("native-follow")||!result.Text.Contains("GET /index")||!result.Text.Contains("200 OK"))throw new Exception("native reassembly");
                filter.Text="dns";compat.Checked=true;filter.Text="http.host";compat.Checked=false;
                if(filter.Text!="dns")throw new Exception("native draft");compat.Checked=true;
                if(filter.Text!="http.host")throw new Exception("shark draft");compat.Checked=false;
                if(!await FollowStream(false)||rows!=6||filter.Text!="tcp.stream == 0")throw new Exception("stream isolation "+rows);
                report.WriteLine("WORKFLOW OK: export, paging, draft restore, stream isolation");
                report.WriteLine("NATIVE OK: large filter, HTTP and independent TCP");
                filter.Text="http.request && http.host == \"lab.example\"";
                if(!await Analyze("filter")||rows!=1||!result.Text.Contains("6\t"))throw new Exception("filter "+result.Text);
                report.WriteLine("Display filter: "+result.Lines[1]);
                filter.Text="tcp.port ==";if(await Analyze("filter")||result.Text.Length==0)throw new Exception("invalid filter");
                if(!await Analyze("follow")||!result.Text.Contains("GET /index")||!result.Text.Contains("200 OK"))throw new Exception("follow "+result.Text);
                report.WriteLine("TCP request and response passed");
                if(!await Analyze("protocols")||rows<1000)throw new Exception("protocols");
                report.WriteLine("Protocol registrations: "+rows);report.WriteLine("PASS");Environment.ExitCode=0;
            }catch(Exception e){report.WriteLine(e.Message);Environment.ExitCode=2;}
        }
        Close();
    }
}