using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.Net.NetworkInformation;

// Windows x64 Npcap ABI. Never resolve driver libraries via PATH or the working directory.
sealed class Capture {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr LoadLibraryEx(string path,IntPtr file,uint flags);
    [DllImport("kernel32.dll",CharSet=CharSet.Ansi,ExactSpelling=true)]
    static extern IntPtr GetProcAddress(IntPtr module,string name);
    static IntPtr lib;
    static T Api<T>(string op) where T:class {
        var p=GetProcAddress(lib,"pcap_"+op);
        if(p==IntPtr.Zero)throw new IOException("Npcap needs an update: "+op);
        return Marshal.GetDelegateForFunctionPointer(p,typeof(T)) as T;
    }
    delegate int Find(out IntPtr devices,StringBuilder err);
    delegate void Release(IntPtr p);
    delegate IntPtr Open(string name,int snap,int promisc,int timeout,StringBuilder err);
    delegate int Mode(IntPtr p,int enabled,StringBuilder err);
    delegate int Compile(IntPtr p,out Program program,string filter,int optimize,uint mask);
    delegate int Install(IntPtr p,ref Program program);
    delegate void Free(ref Program program);
    delegate int Next(IntPtr p,out IntPtr header,out IntPtr bytes);
    delegate int Link(IntPtr p);
    delegate int Stats(IntPtr p,[Out] uint[] counters);
    [StructLayout(LayoutKind.Sequential)] struct Program {public uint size;public IntPtr ins;}
    public sealed class Device {
        public string Id,Name;
        public override string ToString(){return Name;}
    }
    public static List<Device> Devices(){
        if(lib==IntPtr.Zero)lib=LoadLibraryEx(Path.Combine(Environment.SystemDirectory,"Npcap","wpcap.dll"),IntPtr.Zero,0x900);
        if(lib==IntPtr.Zero)throw new IOException("Install Npcap from npcap.com or use Open / Demo without a driver.");
        var list=new List<Device>();var err=new StringBuilder(256);IntPtr head;
        var free=Api<Release>("freealldevs");
        if(Api<Find>("findalldevs")(out head,err)!=0)throw new IOException("Check Npcap permissions: "+err);
        try {
            var adapters=NetworkInterface.GetAllNetworkInterfaces();
            for(var p=head;p!=IntPtr.Zero;p=Marshal.ReadIntPtr(p)){
                string id=Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(p,8));
                bool loop=id==@"\Device\NPF_Loopback";
                string name=loop?"Loopback   /   127.0.0.1":Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(p,16))??id;
                foreach(var a in adapters)if(id.EndsWith(a.Id,StringComparison.OrdinalIgnoreCase)){
                    name=a.Name+"   /   "+a.Description;
                    foreach(var ip in a.GetIPProperties().UnicastAddresses)if(ip.Address.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork){name+="   /   "+ip.Address;break;}
                }
                list.Insert(loop?0:list.Count,new Device{Id=id,Name=name});
            }
        }finally{free(head);}
        return list;
    }
    int used;
    public volatile bool Stop,Ready,Created;
    public volatile int Count, Drops=-1;
    public long Size;
    public string Run(Device dev,string file,string filter,int limit,long budget){
        if(Interlocked.Exchange(ref used,1)!=0)throw new InvalidOperationException("Start a fresh session.");
        var close=Api<Release>("close");var next=Api<Next>("next_ex");var stats=Api<Stats>("stats");
        var err=new StringBuilder(256);
        var p=Api<Open>("open_live")(dev.Id,65535,0,50,err);
        if(p==IntPtr.Zero)throw new IOException("Check adapter and Npcap permission: "+err);
        try {
            if(filter.Length!=0){
                Program code;var free=Api<Free>("freecode");
                if(Api<Compile>("compile")(p,out code,filter,1,uint.MaxValue)!=0)throw new IOException("Invalid capture BPF. Try udp port 53.");
                try{if(Api<Install>("setfilter")(p,ref code)!=0)throw new IOException("Driver rejected capture filter.");}finally{free(ref code);}
            }
            if(Api<Mode>("setnonblock")(p,1,err)!=0)throw new IOException(err.ToString());
            int link=Api<Link>("datalink")(p);
            if(link!=0 && link!=1)throw new IOException("Live capture requires Ethernet or loopback framing.");
            using(var writer=new BinaryWriter(new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.Read))){
                writer.Write(0xa1b2c3d4u);writer.Write(0x00040002);writer.Write(0L);writer.Write(65535);writer.Write(link);writer.Flush();Created=true;
                var buffer=new byte[65535];var counters=new uint[16];long pos=24;int count=0;
                var clock=System.Diagnostics.Stopwatch.StartNew();Ready=true;
                while(!Stop){
                    IntPtr header,data;int rc=next(p,out header,out data);
                    if(rc<0)throw new IOException("Adapter stopped. Check connection and reopen the saved prefix.");
                    if(rc==1){
                        int n=Marshal.ReadInt32(header,8);
                        if(n<0||n>buffer.Length)throw new IOException("Invalid driver length");
                        if(pos+16+n>budget){writer.Flush();Interlocked.Exchange(ref Size,pos);Count=count;return "Storage limit";}
                        Marshal.Copy(header,buffer,0,16);writer.Write(buffer,0,16);
                        Marshal.Copy(data,buffer,0,n);writer.Write(buffer,0,n);pos+=16+n;count++;
                    }
                    if(rc==0||clock.ElapsedMilliseconds>=75||count>=limit){
                        if(Count!=count){writer.Flush();Interlocked.Exchange(ref Size,pos);Count=count;}
                        if(clock.ElapsedMilliseconds>=75){if(stats(p,counters)==0)Drops=(int)counters[1];clock.Restart();}
                    }
                    if(count>=limit)return "Packet limit";
                    if(rc==0)Thread.Sleep(8);
                }
                writer.Flush();Interlocked.Exchange(ref Size,pos);Count=count;return "Stopped";
            }
        }finally{Ready=false;close(p);}
    }
}