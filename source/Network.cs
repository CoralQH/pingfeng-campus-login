using System;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Net.Cache;
using System.Linq;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Threading;
using System.Web;

namespace Pingfeng {
    internal sealed class Connection {
        public string Id, Name, Mac, Gateway;
        public IPAddress IP;
        public bool Wireless;
        public override string ToString() {
            string label=Name.Length>17 ? Name.Substring(0,16)+"…" : Name;
            return (Wireless ? "无线" : "有线")+"  ·  "+label+"  ·  "+IP;
        }
        public string Profile { get {return Id.ToLowerInvariant()+"|"+Gateway;} }
        public bool Same(Connection other){
            return other!=null && other.Profile==Profile && other.Mac==Mac && IP.Equals(other.IP);
        }
        internal static bool Virtual(string description) {
            return Regex.IsMatch(description??"", @"\b(VPN|Tailscale|WireGuard|ZeroTier|OpenVPN|VMware|VirtualBox|Wintun|Hamachi|Loopback|TAP-Windows)\b|Hyper-V Virtual Ethernet|Virtual Ethernet Adapter|虚拟网卡",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        }
        public static Connection[] Scan() {
            var list=new List<Connection>();
            try {
                foreach(var n in NetworkInterface.GetAllNetworkInterfaces()){
                    try {
                        var t=n.NetworkInterfaceType;
                        bool wireless=t==NetworkInterfaceType.Wireless80211;
                        if(n.OperationalStatus!=OperationalStatus.Up || Virtual(n.Description) || (!wireless && t!=NetworkInterfaceType.Ethernet &&
                            t!=NetworkInterfaceType.GigabitEthernet && t!=NetworkInterfaceType.FastEthernetFx && t!=NetworkInterfaceType.FastEthernetT))continue;
                        var props=n.GetIPProperties();
                        var mac=n.GetPhysicalAddress().ToString().ToLowerInvariant();
                        if(mac.Length!=12 || mac=="000000000000")continue;
                        var routes=props.GatewayAddresses.Select(g=>g.Address).Where(Usable).Select(a=>a.ToString()).Distinct().OrderBy(g=>g).ToArray();
                        if(routes.Length==0)continue;
                        foreach(var u in props.UnicastAddresses){
                            if(!Usable(u.Address))continue;
                            list.Add(new Connection{Id=n.Id,Name=n.Name,IP=u.Address,Mac=mac,Wireless=wireless,Gateway=routes[0]});
                        }
                    }catch(NetworkInformationException){}catch(NotSupportedException){}
                }
            } catch(NetworkInformationException) {}
            return list.OrderBy(c=>c.Wireless).ThenBy(c=>c.Name).ToArray();
        }
        public static bool Usable(IPAddress ip) {
            if(ip==null || ip.AddressFamily!=AddressFamily.InterNetwork || IPAddress.IsLoopback(ip))return false;
            byte[] v=ip.GetAddressBytes();
            return v[0]!=0 && v[0]<224 && !(v[0]==169 && v[1]==254);
        }
        public static Connection Resolve(Connection[] choices,string profile) {
            var matches=choices.Where(c=>c.Profile==profile).ToArray();
            return matches.Length==1?matches[0]:null;
        }
        public static Connection Current(string profile){return Resolve(Scan(),profile);}
    }

    internal sealed class Reply {
        public int Code;
        public string Redirect;
        public byte[] Data;
        public string Body {get {return Encoding.ASCII.GetString(Data);}}
    }
    internal sealed class Endpoint {
        public string Controller,Name;
        public bool Same(Endpoint other) {
            return other!=null && Name==other.Name && Controller==other.Controller;
        }
    }
    internal sealed class Result {
        public int Code;
        public Endpoint Target;
        public Result(int code, Endpoint target=null){Code=code;Target=target;}
    }

    internal static class Portal {
        const string Host="http://192.168.6.1";
        const string Probe="http://www.msftconnecttest.com/connecttest.txt";
        const string Script=Host+"/a42.js?v=_1781164829272";
        const string Hash="1DE4075CD78E59527D0E3C70642E7DDB91075F76CA150A7E477812BD087EE056";
        // Strict origin, no proxy, no automatic redirects, no browser state.
        internal static Reply Read(IPAddress source,string address){
            var req=(HttpWebRequest)WebRequest.Create(address);
            req.Proxy=null;req.AllowAutoRedirect=false;req.UseDefaultCredentials=false;
            req.KeepAlive=false;req.Timeout=6500;req.ReadWriteTimeout=6500;
            req.CachePolicy=new RequestCachePolicy(RequestCacheLevel.NoCacheNoStore);
            req.AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate;
            req.ServicePoint.BindIPEndPointDelegate=delegate(ServicePoint _,IPEndPoint remote,int retry){
                if(retry!=0 || remote.AddressFamily!=AddressFamily.InterNetwork)throw new IOException();
                return new IPEndPoint(source,0);
            };
            using(var response=(HttpWebResponse)req.GetResponse())
            using(var body=response.GetResponseStream())
            using(var buf=new MemoryStream()){
                int n; var block=new byte[8192];
                while((n=body.Read(block,0,block.Length))>0){
                    if(buf.Length+n>512000)throw new IOException();
                    buf.Write(block,0,n);
                }
                return new Reply{Code=(int)response.StatusCode,Redirect=response.Headers["Location"],Data=buf.ToArray()};
            }
        }
        internal static bool Online(Reply r){return r.Code==200 && r.Body.Trim()=="Microsoft Connect Test";}
        internal static bool Template(Reply r) {
            if(r.Code!=200)return false;
            using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(r.Data)).Replace("-","")==Hash;
        }
        internal static Endpoint ParseRedirect(string location,Connection c){
            Uri u;
            if(!Uri.TryCreate(location,UriKind.Absolute,out u) || u.Scheme!="http" || u.Host!="192.168.6.1" ||
                u.Port!=80 || u.UserInfo!="" || (u.AbsolutePath!="/a79.htm" && u.AbsolutePath!="/"))return null;
            var q=HttpUtility.ParseQueryString(u.Query);
            if(q["wlanuserip"]!=c.IP.ToString())return null;
            string ac=q["wlanacip"],name=q["wlanacname"];
            IPAddress controller;
            if(!IPAddress.TryParse(ac,out controller) || !Connection.Usable(controller) || controller.ToString()!=ac ||
                String.IsNullOrEmpty(name) || !Regex.IsMatch(name,@"\A[A-Za-z0-9._-]{1,64}\z"))return null;
            return new Endpoint{Controller=ac,Name=name};
        }
        internal static bool LoginPage(Reply r){
            if(r.Code!=200)return false;
            string html=r.Body;
            if(!html.Contains("a41.js") || html.Contains("Dr.COMWebLoginID_1.htm") ||
                Regex.IsMatch(html,@"page\.run\(\s*['""]?[13]"))return false;
            return Regex.IsMatch(html,@"page\.run\(\s*['""]?0?['""]?\s*\)");
        }
        internal static Result Inspect(Connection c,bool diagnostic,Func<IPAddress,string,Reply> get){
            if(c==null)return new Result(10);
            try {
                var first=get(c.IP,Probe);
                if(Online(first)){
                    if(diagnostic && !Template(get(c.IP,Script)))return new Result(13);
                    return new Result(0);
                }
                if(first.Code<300 || first.Code>=400)return new Result(11);
                Endpoint ep=ParseRedirect(first.Redirect,c);
                if(ep==null)return new Result(11);
                if(!LoginPage(get(c.IP,Host+"/")))return new Result(12);
                if(!Template(get(c.IP,Script)))return new Result(13);
                return new Result(1,ep);
            }catch{return new Result(14);}
        }
        internal static int Diagnose(Connection c){
            if(c==null || !c.Same(Connection.Current(c.Profile)))return 10;
            return Inspect(c,true,Read).Code;
        }
        // Credentials are only used in memory for a single user-requested school login.
        // Never log a request, query, response, or exception containing a URL.
        static string LoginUrl(Connection c,Endpoint ep,string id,string pw){
            return Host+":801/eportal/?c=Portal&a=login&callback=dr1003&login_method=1&user_account="+
                Uri.EscapeDataString(",0,"+id)+"&user_password="+Uri.EscapeDataString(pw)+
                "&wlan_user_ip="+c.IP+"&wlan_user_ipv6=&wlan_user_mac="+c.Mac+
                "&wlan_ac_ip="+Uri.EscapeDataString(ep.Controller)+"&wlan_ac_name="+Uri.EscapeDataString(ep.Name)+
                "&jsVersion=3.3.3&v="+new Random().Next(500,10500);
        }
        // Dependencies can be replaced by offline fixtures in the test project.
        internal static int Run(Func<Connection> current,Func<IPAddress,string,Reply> get,
            Func<string[]> load,Action<int> wait){
            Connection c=null;
            Result r=new Result(10);
            for(int i=0;i<15;i++){
                if(i!=0)wait(7000);
                c=current(); r=Inspect(c,false,get);
                if(r.Code==0 || r.Code==13)return r.Code;
                if(r.Code==1)break;
            }
            if(r.Code!=1)return r.Code;
            wait(2000);
            if(!c.Same(current()))return 10;
            Result next=Inspect(c,false,get);
            if(next.Code!=1)return next.Code;
            if(!r.Target.Same(next.Target) || !c.Same(current()))return 11;
            string[] pair;
            try{pair=load();}catch{return 20;}
            if(pair==null || pair.Length!=2 || !Valid(pair[0],pair[1]))return 20;
            try {
                get(c.IP,LoginUrl(c,next.Target,pair[0],pair[1]));
            } catch { /* Never resubmit even when the reply is lost. */ }
            finally {Array.Clear(pair,0,pair.Length);}
            for(int i=0;i<4;i++){
                wait(5000);
                if(!c.Same(current()))return 21;
                try{if(Online(get(c.IP,Probe)))return 0;}catch{}
            }
            return 21;
        }
        internal static bool Valid(string id,string pw) {
            return !String.IsNullOrWhiteSpace(id) && !String.IsNullOrEmpty(pw) && id.Length<=30 && pw.Length<=30 &&
                !id.Any(Char.IsControl) && !pw.Any(Char.IsControl);
        }
        internal static string Explain(int code){
            switch(code){
                case 0:return "外网可用";
                case 1:return "匹配校园网登录页，尚未提交密码";
                case 10:return "未找到唯一匹配的网卡和网关，请刷新或重新选择网络。";
                case 11:return "未匹配校园网跳转，请检查所选网络和登录地址。";
                case 12:return "当前页面不是可识别的待登录页，已停止。";
                case 13:return "登录模板不匹配，可能是网络不同或学校已更新页面。";
                case 14:return "网络检测未完成，请检查校园网连接后重试。";
                case 20:return "本机配置不可用，请重新保存。";
                case 21:return "已尝试一次认证，未确认联网。请在现场核对账号和密码。";
                case 22:return "启动任务的身份或路径不匹配。";
                case 267011:return "等待首次完整启动";
                case 267009:return "正在检查网络";
                default:return "任务返回码 "+code+"，请查看任务计划程序。";
            }
        }
    }
}
