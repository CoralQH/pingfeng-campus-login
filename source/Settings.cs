using System;
using System.Drawing;
using System.Linq;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Pingfeng {
    internal static class Settings {
        static readonly Color Ink=Color.FromArgb(24,45,63), Muted=Color.FromArgb(70,94,111),
            Teal=Color.FromArgb(0,102,104),Light=Color.FromArgb(232,246,244),
            Amber=Color.FromArgb(137,73,19), Cream=Color.FromArgb(255,247,231);
        static Font UI(float size,bool bold=false){return new Font("Microsoft YaHei UI",size,bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Point);}
        static Label LabelAt(Control p,string text,int x,int y,int w,int h,Color color,float size=10,bool bold=false) {
            var l=new Label{Text=text,Location=new Point(x,y),Size=new Size(w,h),ForeColor=color,Font=UI(size,bold),
                TabStop=false,TabIndex=50+p.Controls.Count,TextAlign=ContentAlignment.MiddleLeft,UseMnemonic=false};
            p.Controls.Add(l);return l;
        }
        static Button ButtonAt(Control p,string name,string text,int x,int y,int w,int h,int tab,bool primary=false){
            var b=new Button{Name=name,Text=text,TabIndex=tab,Location=new Point(x,y),Size=new Size(w,h),
                BackColor=primary?Teal:Color.White,ForeColor=primary?Color.White:Teal,FlatStyle=FlatStyle.Flat,
                UseVisualStyleBackColor=false,Cursor=Cursors.Hand,Font=UI(primary?10.5f:9.5f,primary)};
            b.FlatAppearance.BorderColor=primary?Teal:Color.FromArgb(176,206,205);
            b.FlatAppearance.MouseOverBackColor=primary?Color.FromArgb(0,85,88):Light;
            b.FlatAppearance.MouseDownBackColor=primary?Color.FromArgb(0,69,72):Color.FromArgb(219,240,237);
            p.Controls.Add(b);return b;
        }
        static Panel Bar(Control p,int y,int h,Color color){
            var panel=new Panel{Location=new Point(24,y),Size=new Size(520,h),BackColor=color,TabStop=false,TabIndex=30+y};
            p.Controls.Add(panel);return panel;
        }
        internal static Form Create(bool admin,Mode mode,string status,Connection[] choices,string previous){
            const string product="屏峰校园网自动登录系统";
            var f=new Form{Text=product+"  V1.0",StartPosition=FormStartPosition.CenterScreen,Font=UI(10),
                BackColor=Color.White,ForeColor=Ink,AutoScaleMode=AutoScaleMode.Dpi,
                ClientSize=new Size(568,530),FormBorderStyle=FormBorderStyle.FixedSingle,MaximizeBox=false,
                AutoScroll=true,AutoScrollMinSize=new Size(564,530)};
            f.SuspendLayout();
            if(Screen.PrimaryScreen!=null && Screen.PrimaryScreen.WorkingArea.Height<590)
                f.ClientSize=new Size(568+SystemInformation.VerticalScrollBarWidth,Math.Max(270,Screen.PrimaryScreen.WorkingArea.Height-55));
            var icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            if(icon!=null) {
                f.Icon=icon;
                var pic=new PictureBox{Bounds=new Rectangle(24,20,44,44),SizeMode=PictureBoxSizeMode.Zoom,TabStop=false,TabIndex=99};
                using(var big=new Icon(icon,48,48))pic.Image=big.ToBitmap();
                f.Controls.Add(pic);f.Disposed+=delegate{pic.Image.Dispose();icon.Dispose();};
            }
            LabelAt(f,product,79,13,370,32,Ink,15,true);
            LabelAt(f,"V1.0    /    Windows 开机认证    /    非官方工具",81,43,346,23,Muted,9);
            var modeText=LabelAt(f,admin?"管理员模式":"只读模式",433,26,110,28,Teal,9.5f,true);
            modeText.TextAlign=ContentAlignment.MiddleRight;
            bool existing=mode==Mode.Legacy || mode==Mode.Current;
            var banner=Bar(f,82,76,Light);
            var heading=LabelAt(banner,"",12,5,365,25,Teal,10,true);
            var info=LabelAt(banner,"",12,29,370,42,Muted,9.2f);
            Action<string,string,bool> note=(title,detail,warn)=>{
                banner.BackColor=warn?Cream:Light; heading.ForeColor=warn?Amber:Teal;
                heading.Text=title;info.Text=detail;
            };
            var stateTitle=mode==Mode.Current?"已设置开机登录":mode==Mode.Legacy?"已检测到旧版":mode==Mode.Empty?"尚未启用":"检查本机配置";
            if(!admin)note("先以管理员身份设置","点击右下角的按钮，在新窗口填写账号和密码。",false);
            else note(stateTitle,status,mode==Mode.Unknown);
            var check=ButtonAt(banner,"Check","只读检查",395,20,112,36,0);
            banner.TabIndex=8;
            LabelAt(f,"网络连接",24,179,90,28,Ink,10,true);
            var networks=new ComboBox{Name="Network",AccessibleName="网络连接",TabIndex=0,DropDownStyle=ComboBoxStyle.DropDownList,
                Bounds=new Rectangle(125,179,314,29),DropDownWidth=460,IntegralHeight=true,MaxDropDownItems=6};
            f.Controls.Add(networks);
            var refresh=ButtonAt(f,"Refresh","刷新",451,176,93,33,7);
            var idCaption=LabelAt(f,"校园网账号",24,228,94,28,Ink,10,true);
            var passCaption=LabelAt(f,"校园网密码",24,277,94,28,Ink,10,true);
            var id=new TextBox{Name="Account",AccessibleName="校园网账号",TabIndex=1,Location=new Point(125,228),Width=419,
                MaxLength=30,Font=UI(11.5f),BorderStyle=BorderStyle.FixedSingle};
            var pw=new TextBox{Name="Password",AccessibleName="校园网密码",TabIndex=2,Location=new Point(125,277),Width=314,
                MaxLength=30,Font=UI(11.5f),BorderStyle=BorderStyle.FixedSingle,UseSystemPasswordChar=true};
            f.Controls.Add(id);f.Controls.Add(pw);id.BringToFront();pw.BringToFront();
            idCaption.Click+=delegate{id.Focus();};passCaption.Click+=delegate{pw.Focus();};
            var toggle=ButtonAt(f,"Toggle","显示密码",451,274,93,33,3);
            LabelAt(f,"仅显示本次输入。15 秒后或切换窗口时自动隐藏。",124,309,420,26,Muted,9);
            var notice=Bar(f,346,60,Cream);
            LabelAt(notice,"校园网通过 HTTP 发送账号和密码，可能被截获或记录。\n凭据在本机加密保存。请勿在不受信任的电脑上启用。",11,3,498,54,Amber,9.5f);
            var accept=new CheckBox{Name="Consent",TabIndex=4,Text="我有权使用此账号，并接受 HTTP 明文传输风险。",ForeColor=Ink,
                Location=new Point(26,413),Size=new Size(520,34),Cursor=Cursors.Hand,Font=UI(9.8f)};
            f.Controls.Add(accept);
            Bar(f,456,1,Color.FromArgb(221,230,232));
            var remove=ButtonAt(f,"Remove","移除任务和凭据",24,472,158,40,6);
            remove.ForeColor=Color.FromArgb(147,55,43);remove.Visible=admin && existing;
            if(!existing || !admin) LabelAt(f,"保存时不会断网或重启。",22,472,266,40,Muted,9.5f);
            string saveText=!admin?"以管理员身份设置":mode==Mode.Legacy?"更新旧版并启用":mode==Mode.Current?"更新账号和设置":"保存并启用";
            var save=ButtonAt(f,"Save",saveText,337,472,207,40,5,true);

            bool editable=admin && mode!=Mode.Unknown;
            bool busy=false;
            var timer=new Timer{Interval=15000};
            Action<bool> reveal=visible=>{
                timer.Stop();
                if(pw.IsDisposed)return;
                if(visible==pw.UseSystemPasswordChar){
                    int start=pw.SelectionStart, length=pw.SelectionLength;
                    pw.UseSystemPasswordChar=!visible;
                    pw.Select(start,length);
                }
                toggle.Text=visible?"隐藏密码":"显示密码";
                if(visible)timer.Start();
            };
            toggle.Click+=delegate{reveal(pw.UseSystemPasswordChar);};
            timer.Tick+=delegate{reveal(false);};
            f.Deactivate+=delegate{reveal(false);};
            f.Resize+=delegate{if(f.WindowState==FormWindowState.Minimized)reveal(false);};
            f.FormClosing+=delegate{reveal(false);pw.Clear();};
            f.Disposed+=delegate{timer.Dispose();};
            Action sync=delegate{
                bool ready=editable && !busy;
                id.Enabled=pw.Enabled=accept.Enabled=toggle.Enabled=ready;
                networks.Enabled=refresh.Enabled=!busy;
                check.Enabled=!busy && networks.SelectedIndex>=0;
                remove.Enabled=!busy && existing && admin;
                save.Enabled=!busy && (!admin || (editable && accept.Checked && networks.SelectedIndex>=0 && Portal.Valid(id.Text.Trim(),pw.Text)));
                save.BackColor=save.Enabled?Teal:Color.FromArgb(224,233,234);
                save.FlatAppearance.BorderColor=save.Enabled?Teal:Color.FromArgb(211,222,224);
            };
            Action<Connection[],string> populate=(array,key)=>{
                networks.Items.Clear(); networks.Items.AddRange(array);
                var same=array.Where(c=>Service.Fingerprint(c.Profile)==key).ToArray();
                if(same.Length==1)networks.SelectedItem=same[0];
                else if(array.Length==1 && String.IsNullOrEmpty(key))networks.SelectedIndex=0;
                else if(array.Length==0)note("尚未检测到网络连接","接入校园网并取得 IPv4 地址后，点击“刷新”。",true);
                else note("请选择校园网连接","在下拉框中选择本机连接校园网的网卡。",false);
                sync();
            };
            populate(choices,previous);
            refresh.Click+=delegate{
                reveal(false);
                var c=networks.SelectedItem as Connection;
                note("正在刷新","重新读取本机网卡，不会更改网络连接。",false);
                populate(Connection.Scan(),c==null?"":Service.Fingerprint(c.Profile));
                if(networks.SelectedIndex>=0)note("已刷新","请核对当前连接，也可以点击“只读检查”。",false);
            };
            networks.SelectedIndexChanged+=delegate{
                reveal(false);sync();
                if(networks.SelectedIndex>=0)note("已选择连接","点击“只读检查”可确认当前网络和认证模板，无需密码。",false);
            };
            accept.CheckedChanged+=delegate{sync();};
            pw.TextChanged+=delegate{sync();};
            id.TextChanged+=delegate{sync();};
            Func<Connection,Task<bool>> test=async c=>{
                note("正在检查网络","正在核对连接和校园网登录模板，未提交密码。",false);
                int result;
                try{result=await Task.Run(()=>Portal.Diagnose(c));}catch{result=14;}
                if(f.IsDisposed || f.Disposing)return false;
                if(result==0 || result==1){
                    note(result==0?"已联网，登录模板匹配":"已找到校园网登录页","只读检查通过。没有提交密码，也未验证账号和密码。",false);
                    return true;
                }
                note("检查未通过",Portal.Explain(result),true);
                return false;
            };
            check.Click+=async delegate{
                reveal(false);busy=true;sync();
                try{await test(networks.SelectedItem as Connection);}
                finally{busy=false;if(!f.IsDisposed)sync();}
            };
            save.Click+=async delegate{
                if(!admin){
                    try{Process.Start(new ProcessStartInfo(Application.ExecutablePath){Verb="runas",UseShellExecute=true});f.Close();}
                    catch{note("未获得管理员权限","设置未更改。请在 Windows 弹窗中确认后重试。",true);}
                    return;
                }
                var c=networks.SelectedItem as Connection;
                if(!editable || !accept.Checked || !Portal.Valid(id.Text.Trim(),pw.Text) || c==null || busy)return;
                reveal(false);
                if(existing && MessageBox.Show(f,"将使用本次输入替换本机旧配置。开机任务只保留一个，当前连接不会中断。继续吗？",
                    product,MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
                busy=true;sync();
                try {
                    if(!await test(c) || f.IsDisposed || f.Disposing)return;
                    Service.Save(mode,c,id.Text.Trim(),pw.Text);
                    pw.Clear();
                    MessageBox.Show(f,"已保存。下一次完整启动时，程序会在需要认证时尝试登录一次。\n\n本次没有验证密码。首次测试请等有人在电脑旁时再重启。",product,
                        MessageBoxButtons.OK,MessageBoxIcon.Information);
                    f.Close();
                } catch(Exception ex){
                    if(!f.IsDisposed)note("保存未完成","请从解压目录运行，并确认启动任务已结束。代码 0x"+ex.HResult.ToString("X8"),true);
                } finally{busy=false;if(!f.IsDisposed)sync();}
            };
            remove.Click+=delegate{
                if(!admin || !existing || busy)return;
                reveal(false);
                if(MessageBox.Show(f,"确认删除本工具的开机任务和本机保存的凭据？当前校园网连接将保留。",product,
                    MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
                try{Service.Remove(mode);MessageBox.Show(f,"已移除开机任务和本机凭据。",product);f.Close();}
                catch(Exception ex){note("移除未完成","请从解压目录运行，并确认启动任务已结束。代码 0x"+ex.HResult.ToString("X8"),true);}
            };
            f.ResumeLayout(true);
            if(!admin)f.ActiveControl=save;
            else if(networks.SelectedIndex<0)f.ActiveControl=networks;
            else if(editable)f.ActiveControl=id;
            return f;
        }
    }
}
