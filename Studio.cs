using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Drawing;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Windows.Forms;

sealed class Studio:Form {
    readonly string home=AppDomain.CurrentDomain.BaseDirectory;
    readonly ComboBox device=new ComboBox{Width=305,DropDownStyle=ComboBoxStyle.DropDownList,DropDownWidth=650};
    readonly TextBox bpf=new TextBox{Width=220,MaxLength=512},dest=new TextBox{Width=390},display=new TextBox{Width=365,MaxLength=1024};
    readonly NumericUpDown max=new NumericUpDown{Maximum=100000,Minimum=1,Value=25000,Width=80},mb=new NumericUpDown{Maximum=512,Minimum=1,Value=64,Width=62};
    readonly CheckBox follow=new CheckBox{Text="Follow latest",AutoSize=true,Checked=true},pause=new CheckBox{Text="Pause display",AutoSize=true};
    readonly Label state=new Label{Dock=DockStyle.Bottom,Height=31,TextAlign=ContentAlignment.MiddleLeft},notice=new Label{Dock=DockStyle.Bottom,Height=26,AutoEllipsis=true};
    readonly DataGridView grid=new DataGridView{Dock=DockStyle.Fill,ReadOnly=true,VirtualMode=true,AllowUserToAddRows=false,AllowUserToDeleteRows=false,AllowUserToOrderColumns=true,RowHeadersVisible=false,SelectionMode=DataGridViewSelectionMode.FullRowSelect,MultiSelect=false,BorderStyle=BorderStyle.None,CellBorderStyle=DataGridViewCellBorderStyle.SingleHorizontal,BackgroundColor=Color.White};
    readonly TreeView tree=new TreeView{Dock=DockStyle.Fill,HideSelection=false,BorderStyle=BorderStyle.None};
    readonly RichTextBox hex=new RichTextBox{Dock=DockStyle.Fill,ReadOnly=true,WordWrap=false,DetectUrls=false,BorderStyle=BorderStyle.None,Font=new Font("Consolas",10),BackColor=Color.White};
    readonly Timer timer=new Timer{Interval=220};
    readonly Stopwatch elapsed=new Stopwatch();
    readonly Color red=Color.FromArgb(166,26,56),ink=Color.FromArgb(31,43,57);
    readonly List<Control> idle=new List<Control>();
    Button stop,start;
    Capture live;
    string path="",expr="",phase="Ready",error="";
    long scanned=-1;
    int revision;
    bool loading;volatile bool closing;
    List<string[]> rows=new List<string[]>();
    FlowLayoutPanel Bar(){var p=new FlowLayoutPanel{AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,Dock=DockStyle.Top,Padding=new Padding(6,1,4,1)};Controls.Add(p);return p;}
    Button Action(FlowLayoutPanel bar,string title,Action fn,bool locked=true){
        var b=new Button{Text=title,AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,FlatStyle=FlatStyle.Flat,Padding=new Padding(6,0,6,0),BackColor=Color.White,ForeColor=ink};
        b.FlatAppearance.BorderColor=Color.FromArgb(202,208,218);b.Click+=(s,e)=>{try{fn();}catch(Exception ex){notice.Text=ex.Message;}};
        bar.Controls.Add(b);if(locked)idle.Add(b);return b;
    }
    void Field(FlowLayoutPanel p,string text,Control c,bool locked=true){
        p.Controls.Add(new Label{Text=text,AutoSize=true,Margin=new Padding(8,8,2,0)});c.Margin=new Padding(3,5,3,2);p.Controls.Add(c);if(locked)idle.Add(c);
    }
    public Studio(){
        Text="Hemaframe   /   Packet inspector";Font=new Font("Segoe UI",9.5f);MinimumSize=new Size(840,570);Width=1260;Height=760;
        BackColor=Color.FromArgb(240,243,247);ForeColor=ink;StartPosition=FormStartPosition.CenterScreen;
        var split=new SplitContainer{Size=new Size(1200,540),Orientation=Orientation.Horizontal,Dock=DockStyle.Fill,SplitterWidth=6,SplitterDistance=310};
        var bottom=new SplitContainer{Size=new Size(1200,215),Dock=DockStyle.Fill,SplitterDistance=465,SplitterWidth=6};
        split.Panel1.Controls.Add(grid);split.Panel2.Controls.Add(bottom);bottom.Panel1.Controls.Add(tree);bottom.Panel2.Controls.Add(hex);
        Controls.Add(split);Controls.Add(notice);Controls.Add(state);
        var view=Bar();Field(view,"Display",display,false);Action(view,"Apply",Apply,false);Action(view,"Clear",()=>{display.Clear();Apply();},false);
        view.Controls.Add(follow);view.Controls.Add(pause);follow.Margin=pause.Margin=new Padding(10,8,2,0);
        display.KeyDown+=(s,e)=>{if(e.KeyCode==Keys.Enter){Apply();e.SuppressKeyPress=true;}};
        var save=Bar();Field(save,"Save PCAP",dest);Action(save,"Browse...",()=>{using(var d=new SaveFileDialog{Filter="New capture|*.pcap"})if(d.ShowDialog()==DialogResult.OK)dest.Text=d.FileName;});
        Field(save,"Packets",max);Field(save,"MiB",mb);Action(save,"Reopen",()=>Open(dest.Text));
        var bar=Bar();Field(bar,"Interface",device);Field(bar,"Capture BPF",bpf);start=Action(bar,"Start capture",Begin);start.BackColor=red;start.ForeColor=Color.White;
        stop=Action(bar,"Stop",()=>{if(live!=null)live.Stop=true;},false);stop.Enabled=false;Action(bar,"Refresh",Discover);
        var menu=Bar();menu.BackColor=ink;menu.Controls.Add(new Label{AutoSize=true,Text="HEMAFRAME",ForeColor=Color.White,Font=new Font(Font,FontStyle.Bold),Margin=new Padding(8,8,20,4)});
        Action(menu,"Open...",Pick);Action(menu,"Demo",()=>Open(Path.Combine(home,"demo.pcap")));
        Action(menu,"Streams && export",()=>{var w=new Workbench();w.Show(this);if(path!="")w.Open(path);});
        Action(menu,"Compare",()=>new Desktop(false).Show(this));Action(menu,"Filter help",()=>MessageBox.Show("Capture BPF controls what is saved. Example: udp port 53\nDisplay controls visible rows only. Examples: dns, tcp.port == 80 && !http, ip.addr == 192.0.2.14\nCtrl+O open   Ctrl+L filter   F8 stop\nRight-click a row for a filter. Select fields or bytes below.","Hemaframe"),false);
        var widths=new[]{65,145,168,168,90,72,300};int i=0;
        foreach(string col in new[]{"No.","Time (UTC)","Source","Destination","Protocol","Bytes","Info"}){
            var column=new DataGridViewTextBoxColumn{HeaderText=col,Width=widths[i++],SortMode=DataGridViewColumnSortMode.NotSortable};grid.Columns.Add(column);
        }
        grid.Columns[6].AutoSizeMode=DataGridViewAutoSizeColumnMode.Fill;grid.Columns[6].MinimumWidth=200;
        grid.GridColor=Color.FromArgb(226,231,237);grid.DefaultCellStyle.SelectionBackColor=ink;grid.RowTemplate.Height=24;
        grid.CellValueNeeded+=(s,e)=>{if(e.RowIndex>=0&&e.RowIndex<rows.Count)e.Value=rows[e.RowIndex][e.ColumnIndex+18];};
        grid.CellFormatting+=(s,e)=>{if(e.RowIndex>=0&&e.RowIndex<rows.Count){string t=rows[e.RowIndex][3];e.CellStyle.BackColor=t=="DNS"?Color.Lavender:t=="UDP"?Color.AliceBlue:t=="HTTP"?Color.Honeydew:Color.White;}};
        grid.SelectionChanged+=(s,e)=>Inspect();grid.CellMouseDown+=(s,e)=>{if(e.RowIndex>=0){follow.Checked=false;grid.CurrentCell=grid[0,e.RowIndex];}};
        grid.MouseWheel+=(s,e)=>follow.Checked=false;grid.KeyDown+=(s,e)=>follow.Checked=false;
        var ctx=new ContextMenuStrip();ctx.Items.Add("Apply destination port as filter",null,(s,e)=>Port(true));ctx.Items.Add("Prepare port filter",null,(s,e)=>Port(false));grid.ContextMenuStrip=ctx;
        tree.AfterSelect+=(s,e)=>Highlight(e.Node);hex.MouseUp+=(s,e)=>Locate();
        KeyPreview=true;KeyDown+=(s,e)=>{if(e.Control&&e.KeyCode==Keys.L)display.Focus();if(e.Control&&e.KeyCode==Keys.O&&live==null)Pick();if(e.KeyCode==Keys.F8)stop.PerformClick();};
        timer.Tick+=(s,e)=>Tick();Shown+=(s,e)=>{Discover();Tick();timer.Start();};
        FormClosing+=(s,e)=>{if(live!=null||loading){e.Cancel=true;closing=true;Enabled=false;revision++;if(live!=null)live.Stop=true;}};
        FormClosed+=(s,e)=>timer.Dispose();
    }
    void Discover(){
        device.Items.Clear();start.Enabled=false;
        if(Environment.GetEnvironmentVariable("HEMAFRAME_NO_CAPTURE")=="1"){notice.Text="Capture disabled. Open a file or try Demo.";return;}
        try{foreach(var d in global::Capture.Devices())device.Items.Add(d);
            if(device.Items.Count>0&&device.Items[0].ToString().StartsWith("Loopback"))device.SelectedIndex=0;
            start.Enabled=device.Items.Count>0;notice.Text=start.Enabled?"  Choose a new .pcap destination to record, or open Demo to explore eight generated packets.":"No devices. Check Npcap service and permissions.";
        }catch(Exception ex){notice.Text=ex.Message;}
    }
    void Pick(){using(var d=new OpenFileDialog{Filter="Capture|*.pcap;*.pcapng;*.cap"})if(d.ShowDialog()==DialogResult.OK)Open(d.FileName);}
    void Open(string file){
        if(!File.Exists(file)){notice.Text="Choose an existing capture.";return;}
        Reset(file);phase="File";Tick();
    }
    void Reset(string file){revision++;path=file;scanned=-1;error="";notice.Text="";pause.Checked=false;rows.Clear();grid.RowCount=0;tree.Nodes.Clear();hex.Clear();Text="Hemaframe   /   "+Path.GetFileName(file);}
    void Begin(){
        if(closing||live!=null||!start.Enabled)return;
        var dev=device.SelectedItem as Capture.Device;string file=dest.Text,filter=bpf.Text.Trim();
        if(dev==null||!System.Text.RegularExpressions.Regex.IsMatch(file,@"^[a-zA-Z]:[\\/]")||file.IndexOfAny(Path.GetInvalidPathChars())>=0||file.IndexOf(':',2)>=0||!file.EndsWith(".pcap",StringComparison.OrdinalIgnoreCase)||File.Exists(file)){notice.Text="Select an interface and a new file ending in .pcap. Existing files are never replaced.";return;}
        if(!System.Text.RegularExpressions.Regex.IsMatch(filter,@"^[ -~]*$")){notice.Text="Use ASCII capture filters.";return;}
        int count=(int)max.Value;long budget=(long)mb.Value*1048576;
        file=Path.GetFullPath(file);
        if(!Directory.Exists(Path.GetDirectoryName(file))){notice.Text="Choose a new file in an existing folder.";return;}
        Reset(file);
        Record(dev,file,filter,count,budget);
    }
    async void Record(Capture.Device dev,string file,string filter,int count,long budget){
        var session=live=new Capture();
        try{
            foreach(var c in idle)c.Enabled=false;stop.Enabled=true;
            elapsed.Restart();phase="Starting";Tick();
            phase=await Task.Run(()=>session.Run(dev,file,filter,count,budget));
        }
        catch(Exception ex){phase="Capture failed";error=ex.Message;if(!session.Created)path="";}
        finally{elapsed.Stop();live=null;stop.Enabled=false;foreach(var c in idle)c.Enabled=true;pause.Checked=false;scanned=-1;revision++;Tick();}
    }
    void Apply(){expr=display.Text.Trim();revision++;scanned=-1;error="";pause.Checked=false;Tick();}
    void Tick(){
        if(closing){if(!loading&&live==null)Close();return;}
        long size=live==null?0:System.Threading.Interlocked.Read(ref live.Size);
        bool active=live!=null&&live.Ready;
        state.BackColor=active?red:ink;state.ForeColor=Color.White;
        state.Text="   "+(active?"RECORDING":phase)+"  |  "+rows.Count+" shown";
        if(active){double sec=Math.Max(.001,elapsed.Elapsed.TotalSeconds);state.Text+=String.Format("    /    {0} captured     {1:F1} s     avg {2:F1} pkt/s     {3:F1} KiB/s     drops {4}{5}",live.Count,sec,live.Count/sec,size/sec/1024,live.Drops<0?"n/a":live.Drops.ToString(),pause.Checked?"     DISPLAY PAUSED":"");}
        if(error!="")notice.Text=error;
        if(loading||error!=""||path==""||size==scanned||live!=null&&(pause.Checked||size<24))return;
        Scan(path,expr,size,revision);
    }
    async void Scan(string file,string filter,long size,int stamp){
        loading=true;scanned=size;
        try{
            var data=await Task.Run(()=>ReadRows(file,filter,size));
            if(stamp!=revision)return;
            if(pause.Checked&&live!=null){scanned=-1;return;}
            int old=grid.CurrentCell==null?0:grid.CurrentCell.RowIndex;
            bool pinned=!follow.Checked&&old<rows.Count&&old<data.Count&&rows[old][0]==data[old][0]&&size>0;
            rows=data;grid.RowCount=rows.Count;grid.Invalidate();
            if(rows.Count>0){int row=follow.Checked?rows.Count-1:Math.Min(rows.Count-1,old);if(!pinned){grid.CurrentCell=grid[0,row];Inspect();}}
            else{tree.Nodes.Clear();hex.Clear();notice.Text="No matching frames. Clear the display filter to see all saved packets.";}
        }catch(Exception ex){if(stamp==revision){error=ex.Message;rows.Clear();grid.RowCount=0;tree.Nodes.Clear();hex.Clear();}}
        finally{loading=false;}
    }
    List<string[]> ReadRows(string file,string filter,long size){
        if(!System.Text.RegularExpressions.Regex.IsMatch(filter,@"^[a-zA-Z0-9_ .!=&|]*$"))throw new IOException("Unsupported display filter. See Filter help.");
        var args="\""+file+"\" --inspect \""+filter+"\""+(size==0?"":" "+size);
        var info=new ProcessStartInfo(Path.Combine(home,"hemaframe-cli.exe"),args){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true};
        var result=new List<string[]>();
        using(var p=Process.Start(info)){
            var clock=Stopwatch.StartNew();
            try{
                while(true){
                    if(closing||clock.ElapsedMilliseconds>=30000)throw new IOException("Analysis cancelled or timed out.");
                    var read=p.StandardOutput.ReadLineAsync();
                    while(!read.Wait(100))if(closing||clock.ElapsedMilliseconds>=30000)throw new IOException("Analysis cancelled or timed out.");
                    string line=read.Result;if(line==null)break;
                    if(result.Count>=100000)throw new IOException("More than 100,000 matches. Narrow Display or use Streams & export for large files.");
                    var r=line.Split('\t');if(r.Length!=18)throw new IOException("Unexpected engine response");Array.Resize(ref r,25);
                    r[18]=r[0];r[19]=r[15]=="-"?"-":new DateTime(1970,1,1).AddTicks(long.Parse(r[15])*10).ToString("HH:mm:ss.ffffff");
                    r[20]=r[16];r[21]=r[17];r[22]=r[3];r[23]=r[2];r[24]=(r[9]==""?"":r[13]+"  →  "+r[14]+"     ")+r[6];result.Add(r);
                }
                if(!p.WaitForExit(2000))throw new IOException("Engine did not exit.");if(p.ExitCode!=0)throw new IOException(p.ExitCode==3?"Invalid display filter. Try udp.port == 53":"Cannot read trace. Check format, length and engine limits.");
            }finally{
                if(!p.HasExited){
                    try{p.Kill();}catch(InvalidOperationException){}
                    catch(System.ComponentModel.Win32Exception){if(!p.HasExited)throw;}
                    if(!p.WaitForExit(2000))throw new IOException("Engine did not stop.");
                }
            }
        }
        return result;
    }
    string[] Current(){var c=grid.CurrentCell;return c==null||c.RowIndex>=rows.Count?null:rows[c.RowIndex];}
    void Port(bool apply){var r=Current();if(r==null||r[9]=="")return;display.Text=r[9].ToLowerInvariant()+".port == "+r[14];if(apply)Apply();else display.Focus();}
    TreeNode Node(TreeNode parent,string label,int at,int len){
        var node=(parent==null?tree.Nodes:parent.Nodes).Add(label);node.Tag=new Point(at,len);return node;
    }
    void Inspect(){
        var r=Current();if(r==null)return;
        tree.BeginUpdate();tree.Nodes.Clear();hex.Clear();
        try{
            int size=(int)Math.Min(long.Parse(r[2]),16384);byte[] b=new byte[size];
            using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite)){
                f.Position=long.Parse(r[1]);if(f.Read(b,0,size)!=size)throw new IOException("Capture changed. Reopen it.");
            }
            var sb=new StringBuilder();
            for(int i=0;i<size;i+=16){
                sb.Append(i.ToString("x4")+"  ");
                for(int j=i;j<i+16;j++)sb.Append(j<size?b[j].ToString("x2")+" ":"   ");
                sb.Append(" ");for(int j=i;j<Math.Min(i+16,size);j++)sb.Append(b[j]>=32&&b[j]<127?(char)b[j]:'.');sb.Append('\n');
            }
            hex.Text=sb.ToString();
            Node(null,"Frame "+r[0]+"    /    "+r[2]+" captured bytes",0,size);
            int n=int.Parse(r[8]),t=int.Parse(r[10]),body=int.Parse(r[11]),end=int.Parse(r[12]);
            if(r[7]!=""){
                if(n>0)Node(null,"Link header    /    "+n+" bytes",0,n);
                var ip=Node(null,r[7]+"    "+r[16]+"  →  "+r[17],n,t-n);
                int len=r[7]=="IPv4"?4:16,src=n+(len==4?12:8);
                Node(ip,"Source: "+r[16],src,len);Node(ip,"Destination: "+r[17],src+len,len);
            }
            if(r[9]!=""){
                var transport=Node(null,r[9]+(r[4]=="-"?"":"    /    Stream "+r[4]),t,body-t);
                Node(transport,"Source port: "+r[13],t,2);Node(transport,"Destination port: "+r[14],t+2,2);
                if(end>body)Node(null,r[3]+" payload    /    "+r[6],body,end-body);
            }
            tree.ExpandAll();notice.Text="  Frame "+r[0]+"     "+r[5]+(r[9]==""?"":"     Destination port: "+r[14])+"     /     file offset "+r[1]+(long.Parse(r[2])>size?"     First 16 KiB shown":"");
        }catch(Exception ex){notice.Text=ex.Message;}finally{tree.EndUpdate();}
    }
    void Highlight(TreeNode node){
        Point range=(Point)node.Tag;hex.SelectAll();hex.SelectionBackColor=hex.BackColor;hex.SelectionColor=hex.ForeColor;
        int first=-1;
        for(int i=range.X;i<Math.Min(16384,range.X+range.Y);){
            int line=hex.GetFirstCharIndexFromLine(i/16);if(line<0)break;
            int col=i%16,n=Math.Min(16-col,range.X+range.Y-i);if(first<0)first=line;
            hex.Select(line+6+col*3,n*3-1);hex.SelectionBackColor=red;hex.SelectionColor=Color.White;
            hex.Select(line+55+col,n);hex.SelectionBackColor=red;hex.SelectionColor=Color.White;i+=n;
        }
        hex.Select(Math.Max(0,first),0);hex.ScrollToCaret();
    }
    void Locate(){
        int pos=hex.SelectionStart,line=hex.GetLineFromCharIndex(pos),col=pos-hex.GetFirstCharIndexFromLine(line);
        if(col<6||col==54||col>70)return;int index=line*16+(col>=55?col-55:(col-6)/3);
        TreeNode match=null;
        foreach(TreeNode n in tree.Nodes){if(ContainsByte(n,index))match=n;foreach(TreeNode child in n.Nodes)if(ContainsByte(child,index))match=child;}
        if(match!=null){tree.SelectedNode=match;match.EnsureVisible();}
    }
    bool ContainsByte(TreeNode n,int index){var r=(Point)n.Tag;return r.X<=index&&index<r.X+r.Y;}
}