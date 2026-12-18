using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

[assembly:System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly:System.Reflection.AssemblyFileVersion("1.0.0.0")]
[assembly:System.Reflection.AssemblyProduct("屏峰校园网自动登录系统")]
[assembly:System.Reflection.AssemblyTitle("屏峰校园网自动登录系统 V1.0")]
namespace Pingfeng {
    internal enum Mode { Empty, Legacy, Current, Unknown }
    internal static class Service {
        // The existing desktop edition uses these paths too. Avoid duplicate startup tasks.
        const string TaskName="ZJUT-Pingfeng-Wired-Login";
        static readonly string Home=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),TaskName);
        static readonly string App=Path.Combine(Home,"Pingfeng.exe");
        static readonly string Key=Path.Combine(Home,"campus.bin");
        static readonly string Route=Path.Combine(Home,"network.dat");
        static readonly string[] Files={App,Key,Route};
        static bool AtHome { get {return String.Equals(Application.ExecutablePath,App,StringComparison.OrdinalIgnoreCase);} }
        internal static bool Admin {get{return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);}}
        static dynamic Scheduler() {
            dynamic service=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service"));
            service.Connect();
            return service;
        }
        static dynamic Definition(dynamic svc) {
            dynamic def=svc.NewTask(0);
            def.RegistrationInfo.Description="屏峰校园网自动登录系统 V1.0 · 电脑启动时按需认证一次";
            def.Principal.UserId="S-1-5-19";def.Principal.LogonType=5;def.Principal.RunLevel=0;
            def.Settings.ExecutionTimeLimit="PT5M";def.Settings.MultipleInstances=2;
            def.Settings.AllowDemandStart=false;def.Settings.DisallowStartIfOnBatteries=false;def.Settings.StopIfGoingOnBatteries=false;
            dynamic t=def.Triggers.Create(8);t.Delay="PT25S";t.Enabled=true;
            dynamic a=def.Actions.Create(0);a.Path=App;a.Arguments="--boot";a.WorkingDirectory=Home;
            return def;
        }
        internal static bool Ours(string xml) {
            var doc=new XmlDocument{XmlResolver=null};
            doc.LoadXml(xml);
            var list=doc.SelectNodes("/*[local-name()='Task']/*[local-name()='Actions']/*");
            if(list.Count!=1 || list[0].LocalName!="Exec")return false;
            var command=list[0].SelectSingleNode("*[local-name()='Command']");
            var args=list[0].SelectSingleNode("*[local-name()='Arguments']");
            return command!=null && args!=null && String.Equals(command.InnerText,App,StringComparison.OrdinalIgnoreCase) && args.InnerText=="--boot";
        }
        static bool Linked(string path){return (File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0;}
        static bool GoodFolder() {
            if(!Directory.Exists(Home) || Linked(Home))return false;
            if(!File.Exists(App) || !File.Exists(Key))return false;
            return Directory.GetFileSystemEntries(Home).All(p=>Files.Contains(p,StringComparer.OrdinalIgnoreCase) && !Linked(p) && !Directory.Exists(p));
        }
        internal static Mode State(bool admin,out string message){
            message="选择校园网连接，填写本人的账号和密码。";
            if(!Directory.Exists(Home))return Mode.Empty;
            if(!admin){message="检测到本机有配置。请以管理员身份打开以查看状态。";return Mode.Unknown;}
            try {
                if(GoodFolder()){
                    dynamic job=Scheduler().GetFolder("\\").GetTask(TaskName);
                    if(Ours((string)job.Xml)){
                        if(!File.Exists(Route)){
                            message="旧版仍在使用。重新填写并保存即可升级，原密码不会显示。";
                            return Mode.Legacy;
                        }
                        message="上次任务结果："+Portal.Explain((int)job.LastTaskResult);
                        if(!(bool)job.Enabled)message="开机任务已停用。重新填写并保存即可启用。";
                        return Mode.Current;
                    }
                }
            }catch{}
            message="本机安装状态异常。为保护已有配置，已停止修改。";
            return Mode.Unknown;
        }
        internal static string Fingerprint(string profile) {
            using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(profile))).Replace("-","");
        }
        internal static string SelectedProfile(Mode mode){
            if(mode==Mode.Current && Admin){
                try{return File.ReadAllText(Route).Trim();}catch{}
            }
            return "";
        }
        static DirectorySecurity Acl(){
            var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);
            foreach(string id in new[]{"S-1-5-32-544","S-1-5-18","S-1-5-19"})
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(id),
                    id=="S-1-5-19"?FileSystemRights.ReadAndExecute:FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            return acl;
        }
        static byte[] Seal(string id,string password) {
            byte[] raw=Encoding.UTF8.GetBytes(id+"\n"+password);
            try{return ProtectedData.Protect(raw,null,DataProtectionScope.LocalMachine);}
            finally{Array.Clear(raw,0,raw.Length);}
        }
        internal static void Save(Mode previous,Connection c,string id,string pw) {
            if(!Admin || AtHome || previous==Mode.Unknown || !Portal.Valid(id,pw) || c==null || !c.Same(Connection.Current(c.Profile)))throw new InvalidOperationException();
            using(var mutex=new Mutex(false,@"Local\PingfengCampusSettings")){
                if(!mutex.WaitOne(0))throw new IOException();
                try{
                    string ignore;
                    if(State(true,out ignore)!=previous)throw new IOException();
                    dynamic svc=Scheduler();dynamic root=svc.GetFolder("\\");dynamic def=Definition(svc);
                    bool update=previous!=Mode.Empty;
                    if(update){
                        dynamic job=root.GetTask(TaskName);
                        if(job.State==4 || !Ours((string)job.Xml))throw new IOException();
                    }
                    byte[] cipher=Seal(id,pw);
                    string token=Fingerprint(c.Profile);
                    if(!update)Directory.CreateDirectory(Home,Acl());
                    if(Linked(Home))throw new IOException();
                    string tag=Guid.NewGuid().ToString("N");
                    var tmp=Files.Select(p=>p+"."+tag+".tmp").ToArray();
                    var backup=Files.Select(p=>p+"."+tag+".previous").ToArray();
                    int done=0;bool committed=false;
                    try{
                        using(var src=File.OpenRead(Application.ExecutablePath))
                        using(var dst=new FileStream(tmp[0],FileMode.CreateNew,FileAccess.Write))src.CopyTo(dst);
                        using(var f=new FileStream(tmp[1],FileMode.CreateNew,FileAccess.Write))f.Write(cipher,0,cipher.Length);
                        File.WriteAllText(tmp[2],token,Encoding.ASCII);
                        for(int i=0;i<Files.Length;i++){
                            if(File.Exists(Files[i])){
                                if(!update || Linked(Files[i]))throw new IOException();
                                File.Replace(tmp[i],Files[i],backup[i]);
                            }else File.Move(tmp[i],Files[i]);
                            done++;
                        }
                        root.RegisterTaskDefinition(TaskName,def,update?4:2,"S-1-5-19",null,5);
                        committed=true;
                    }finally{
                        if(!committed){
                            for(int i=done-1;i>=0;i--){
                                if(File.Exists(backup[i]))File.Replace(backup[i],Files[i],null);
                                else File.Delete(Files[i]);
                            }
                        }
                        foreach(var item in tmp)if(File.Exists(item))File.Delete(item);
                        if(committed)foreach(var item in backup)if(File.Exists(item))File.Delete(item);
                        if(!committed && !update && !Directory.EnumerateFileSystemEntries(Home).Any())Directory.Delete(Home,false);
                    }
                }finally{mutex.ReleaseMutex();}
            }
        }
        internal static void Remove(Mode previous) {
            string ignore;
            if(!Admin || AtHome || (previous!=Mode.Current && previous!=Mode.Legacy) || State(true,out ignore)!=previous)throw new IOException();
            dynamic root=Scheduler().GetFolder("\\");dynamic job=root.GetTask(TaskName);
            if(job.State==4 || !Ours((string)job.Xml))throw new IOException();
            root.DeleteTask(TaskName,0);
            foreach(var file in new[]{Key,Route,App})if(File.Exists(file))File.Delete(file);
            Directory.Delete(Home,false);
        }
        static int Boot(){
            if(!AtHome || !WindowsIdentity.GetCurrent().User.IsWellKnown(WellKnownSidType.LocalServiceSid))return 22;
            if(!GoodFolder() || !File.Exists(Route))return 20;
            string token=File.ReadAllText(Route).Trim();
            return Portal.Run(delegate{
                var found=Connection.Scan().Where(c=>Fingerprint(c.Profile)==token).ToArray();
                return found.Length==1?found[0]:null;
            },Portal.Read,delegate{
                byte[] data=ProtectedData.Unprotect(File.ReadAllBytes(Key),null,DataProtectionScope.LocalMachine);
                try{return Encoding.UTF8.GetString(data).Split('\n');}finally{Array.Clear(data,0,data.Length);}
            },Thread.Sleep);
        }
        [STAThread]
        static int Main(string[] args) {
            try {
                if(args.Length==0){
                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    string status;
                    Mode state=State(Admin,out status);
                    using(var form=Settings.Create(Admin,state,status,Connection.Scan(),SelectedProfile(state)))Application.Run(form);
                    return 0;
                }
                if(args.Length!=1)return 24;
                if(args[0]=="--boot")return Boot();
                if(args[0]=="--check"){
                    var choices=Connection.Scan();
                    if(choices.Length!=1)return 10;
                    return Portal.Diagnose(choices[0]);
                }
                if(args[0]=="--validate-task"){
                    string xml=Definition(Scheduler()).XmlText;
                    return Ours(xml) && xml.Contains("BootTrigger") && xml.Contains("S-1-5-19") ? 0 : 23;
                }
                return 24;
            } catch {
                if(args.Length==0)MessageBox.Show("无法打开设置。请在 Windows 10/11 电脑上解压后重试。","屏峰校园网自动登录系统");
                return 25;
            }
        }
    }
}
