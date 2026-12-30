namespace GuardWatch {
    using System;
    using System.Diagnostics;
    using System.IO;
    using System.IO.Pipes;
    using System.Runtime.InteropServices;
    using System.Security.Cryptography;
    using System.Security.Principal;
    using System.Text;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.Win32.SafeHandles;


    // Local, one instance, one request/response at a time. Bind both ends to
    // Windows' actual pipe owner and a fresh capability from inherited stdin.
    internal sealed class Wire {
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint id);
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint id);

        internal static NamedPipeServerStream Listen(string name) {
            var acl = new PipeSecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),
                PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Deny));
            foreach(var sid in new[] {WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid})
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid,null), PipeAccessRights.ReadWrite,
                    System.Security.AccessControl.AccessControlType.Allow));
            return new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous, 4096, 4096, acl);
        }

        internal static byte[] Secret() {
            byte[] key = new byte[32];
            using(var rng=RandomNumberGenerator.Create()) rng.GetBytes(key);
            return key;
        }
        internal static string Digest(string text) {
            using(var sha=SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(text))).Replace("-","");
        }

        readonly PipeStream pipe;
        readonly string session, send, receive;
        readonly byte[] key;
        long sent, received;
        internal Wire(PipeStream stream, bool broker, Process peer, long birth, string nonce, byte[] secret) {
            uint id;
            bool known = broker ? GetNamedPipeClientProcessId(stream.SafePipeHandle,out id)
                                : GetNamedPipeServerProcessId(stream.SafePipeHandle,out id);
            using(var self=Process.GetCurrentProcess()) {
                if (!known || id!=peer.Id || peer.HasExited || peer.StartTime.ToUniversalTime().Ticks!=birth ||
                    peer.SessionId!=self.SessionId || !String.Equals(peer.MainModule.FileName,
                    self.MainModule.FileName,StringComparison.OrdinalIgnoreCase))
                    throw new UnauthorizedAccessException("Unexpected peer");
            }
            if(secret.Length!=32) throw new InvalidDataException();
            pipe=stream; key=secret; session=nonce;
            send=broker?"B":"S"; receive=broker?"S":"B";
        }

        byte[] Tag(string role,long seq,string message) {
            using(var h=new HMACSHA256(key))
                return h.ComputeHash(Encoding.ASCII.GetBytes("lab2|"+session+"|"+role+"|"+seq+"|"+message));
        }
        internal void Write(string message) {
            var data=Encoding.ASCII.GetBytes(message);
            if(data.Length==0 || data.Length>240) throw new InvalidDataException();
            byte[] tag=Tag(send,++sent,message);
            pipe.WriteByte((byte)data.Length);
            pipe.Write(data,0,data.Length);
            pipe.Write(tag,0,tag.Length);
            pipe.Flush();
        }
        internal static byte[] Exact(Stream s,int size) {
            byte[] data=new byte[size];
            for(int at=0;at<size;) {
                int n=s.Read(data,at,size-at);
                if(n<=0) throw new EndOfStreamException();
                at+=n;
            }
            return data;
        }
        internal string Read() {
            int size=pipe.ReadByte();
            if(size<1 || size>240) throw new InvalidDataException();
            byte[] data=Exact(pipe,size);
            foreach(byte b in data) if(b<32 || b>126) throw new InvalidDataException();
            var text=Encoding.ASCII.GetString(data);
            var expected=Tag(receive,++received,text);
            var actual=Exact(pipe,32);
            int diff=0;
            for(int i=0;i<32;i++) diff |= expected[i]^actual[i];
            if(diff!=0) throw new UnauthorizedAccessException("Bad frame");
            return text;
        }
    }

    public sealed class Client : IDisposable {
        const int RoundTrip = 2000;
        Process child;
        // Borrow the original process object. The isolation session owns its lifetime.
        readonly Process protectedProxy;
        public int SupervisorId { get { return child.Id; } }
        public long SupervisorCreated { get { return Birth(child); } }
        NamedPipeServerStream pipe;
        Wire wire;
        string ticket;
        bool closed, failed;
        readonly object rpc = new object();
        const long SampleLimit = 45000, LeaseWindow = 60000;

        static string Name(string id) { return "ClaudeGuard.Session." + id; }
        static long Birth(Process p) { return p.StartTime.ToUniversalTime().Ticks; }
        static string Hash(string text) { return Wire.Digest(text); }
        public static string Fingerprint(string[] fields, string[] paths) {
            if(fields.Length!=11 || paths.Length==0) throw new InvalidDataException();
            var items=(string[])paths.Clone();
            Array.Sort(items,StringComparer.OrdinalIgnoreCase);
            var text=new StringBuilder();
            foreach(string v in fields) text.Append(v.Length).Append(':').Append(v);
            foreach(string v in items) text.Append(v.Length).Append(':').Append(v);
            return Hash(text.ToString());
        }

        public Client(string script, Process proxy) {
            protectedProxy=proxy;
            try {
                using(var me=Process.GetCurrentProcess()) {
                    string id=Guid.NewGuid().ToString("N");
                    pipe=Wire.Listen(Name(id));
                    var pending=pipe.BeginWaitForConnection(null,null);
                    var info=new ProcessStartInfo(me.MainModule.FileName,
                        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" +script+
                        "\" -Supervisor -PipeId "+id+" -ControllerId "+me.Id+" -ControllerStart "+Birth(me)+
                        " -ProxyId "+proxy.Id+" -ProxyStart "+Birth(proxy)) {
                        UseShellExecute=false, CreateNoWindow=true, RedirectStandardInput=true,
                        WorkingDirectory=Path.GetDirectoryName(script)
                    };
                    child=Process.Start(info);
                    byte[] key=Wire.Secret();
                    child.StandardInput.BaseStream.Write(key,0,key.Length);
                    child.StandardInput.Close();
                    var timer=Stopwatch.StartNew();
                    while(!pending.AsyncWaitHandle.WaitOne(50))
                        if(child.HasExited || timer.ElapsedMilliseconds>=12000) throw new TimeoutException();
                    pipe.EndWaitForConnection(pending);
                    wire=new Wire(pipe,true,child,Birth(child),id,key);
                    pipe.WriteByte(1);
                    pipe.Flush();
                    if(Call("BROKER")!="GUARD") throw new InvalidDataException();
                }
            } catch(Exception ex) {
                Abort();
                throw new InvalidOperationException("Guard supervisor startup failed.",ex);
            }
        }

        public void Check() {
            // Expiry stops the proxy before the supervisor finishes recording its exit.
            if(closed || child.HasExited || protectedProxy.HasExited)
                throw new InvalidOperationException("Guard supervisor or isolated proxy unavailable.");
        }
        string Call(string command) {
            lock(rpc) {
                Check();
                if(failed) throw new IOException("Guard supervisor channel invalid.");
                failed=true; // A timed-out task may still own the stream. Never issue STOP on it.
                var reply=Task.Run(delegate(){wire.Write(command);return wire.Read();});
                if(!reply.Wait(RoundTrip)) throw new TimeoutException("Guard supervisor timeout.");
                failed=false;
                return reply.Result;
            }
        }
        public void BeginSample() {
            if(ticket!=null) throw new InvalidOperationException("Guard supervisor duplicate sample.");
            ticket=Call("BEGIN");
            if(ticket.Length<65) throw new InvalidDataException();
        }
        public void Accept(string digest) {
            if(ticket==null || Call("PASS "+ticket+" "+digest)!="ACCEPT")
                throw new InvalidOperationException("Guard supervisor rejected sample.");
            ticket=null;
        }
        void Abort() {
            try {
                if(child!=null && !child.HasExited) {
                    child.Kill();
                    if(!child.WaitForExit(RoundTrip)) throw new TimeoutException("Guard supervisor stop unconfirmed.");
                }
            } finally {
                if(pipe!=null) pipe.Dispose();
                if(child!=null) child.Dispose();
                closed=true;
            }
        }
        // Exit codes 0, 20 and 21 are emitted by Serve only after the owner
        // completed lease disposal. A killed or unresponsive owner is not proof.
        public string ReleaseConfirmedUtc { get; private set; }
        public void CloseClean() { lock(rpc) { CloseChannel(true); } }
        public void Dispose() { lock(rpc) { CloseChannel(false); } }
        void CloseChannel(bool requireClean) {
            if(closed) {
                if(requireClean || ReleaseConfirmedUtc==null)
                    throw new InvalidOperationException("Guard supervisor release unconfirmed.");
                return;
            }
            bool stopSent=false;
            try {
                if(!child.HasExited && !failed && !protectedProxy.HasExited) {
                    try {
                        var sent=Task.Run(delegate(){wire.Write("STOP");});
                        stopSent=sent.Wait(500);
                    } catch(AggregateException) { failed=true; }
                }
                // Signal EOF on a broken channel instead of sending another command.
                if(!stopSent) pipe.Dispose();
                if(!child.WaitForExit(RoundTrip))
                    throw new TimeoutException("Guard supervisor release unconfirmed.");
                int code=child.ExitCode;
                if(code==22) throw new InvalidOperationException("WFP lease release unconfirmed.");
                if(code!=0 && code!=20 && code!=21)
                    throw new InvalidOperationException("Guard supervisor release unconfirmed.");
                ReleaseConfirmedUtc=child.ExitTime.ToUniversalTime().ToString("o");
                if(requireClean && (!stopSent || code!=0))
                    throw new InvalidOperationException("Guard supervisor shutdown was not clean.");
            } finally { Abort(); }
        }

        static long Wall() { return DateTime.UtcNow.Ticks/TimeSpan.TicksPerMillisecond; }
        // No pipe, console, audit or log writes in the expiry loop.
        sealed class ReleaseFailure : Exception {
            internal ReleaseFailure(Exception cause) : base("WFP lease release unconfirmed.",cause) {}
        }

        static void ReleaseLease(ref IDisposable lease, ref string detail) {
            var current=lease;
            lease=null;
            if(current==null) return;
            try { current.Dispose(); }
            catch(Exception ex) {
                object status=ex.Data["WfpCloseStatus"];
                detail=" close="+(status is uint ? ((uint)status).ToString("X8") : "unknown");
                throw new ReleaseFailure(ex);
            }
        }

        public static int Serve(Guid session,int brokerId,long born,int proxyId,long proxyBorn,
            string directory,string[] paths,string baseline) {
            try { return ServeCore(session,brokerId,born,proxyId,proxyBorn,directory,paths,baseline); }
            catch(ReleaseFailure) { return 22; }
        }

        static int ServeCore(Guid session,int brokerId,long born,int proxyId,long proxyBorn,
            string directory,string[] paths,string baseline) {
            string id=session.ToString("N");
            using(var broker=Process.GetProcessById(brokerId))
            using(var proxy=Process.GetProcessById(proxyId)) {
                // Hold the original process handles, never reacquire by PID for cleanup.
                var original=proxy.Handle;
                var owner=broker.Handle;
                if(Birth(proxy)!=proxyBorn || Birth(broker)!=born ||
                   !String.Equals(proxy.MainModule.FileName,Path.Combine(directory,@"Isolated04\MihomoStrict.exe"),StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException();
                var ready=new AutoResetEvent(false);
                var done=new AutoResetEvent(false);
                string request=null,reply=null;
                var io=new Thread(delegate() {
                    try {
                        byte[] key=Wire.Exact(Console.OpenStandardInput(),32);
                        using(var channel=new NamedPipeClientStream(".",Name(id),PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
                            PipeOptions.Asynchronous,TokenImpersonationLevel.Identification,HandleInheritability.None)) {
                            channel.Connect(5000);
                            if(channel.ReadByte()!=1) return;
                            var endpoint=new Wire(channel,false,broker,born,id,key);
                            if(endpoint.Read()!="BROKER") return;
                            endpoint.Write("GUARD");
                            for(;;) {
                                request=endpoint.Read();
                                ready.Set();
                                done.WaitOne();
                                endpoint.Write(reply);
                            }
                        }
                    } catch(Exception) { /* EOF and failed authentication both revoke. */ }
                    finally { request=null;ready.Set(); }
                });
                io.IsBackground=true;
                io.Start();
                var clock=Stopwatch.StartNew();
                long until=LeaseWindow, utc=Wall()+until, start=0,wallStart=0, serial=0;
                string challenge=null;
                IDisposable lease=null;
                bool clean=false;
                string detail="";
                try {
                    while(!broker.HasExited && !proxy.HasExited && clock.ElapsedMilliseconds<until && Wall()<utc) {
                        if(!ready.WaitOne(20)) continue;
                        if(request==null || broker.HasExited || proxy.HasExited || clock.ElapsedMilliseconds>=until || Wall()>=utc) break;
                        if(request=="STOP") {
                            // The path-scoped lease cannot cover an updater's new executable.
                            // Stop the original proxy before acknowledging a clean shutdown.
                            try { if(!proxy.HasExited) proxy.Kill(); }
                            catch(InvalidOperationException) { if(!proxy.HasExited) throw; }
                            catch(System.ComponentModel.Win32Exception) { if(!proxy.HasExited) throw; }
                            ReleaseLease(ref lease,ref detail);
                            if(!proxy.WaitForExit(750)) return 21;
                            clean=true;
                            return 0;
                        }
                        if(request=="BEGIN" && challenge==null) {
                            start=clock.ElapsedMilliseconds;wallStart=Wall();
                            challenge=id+"."+(++serial)+"."+Convert.ToBase64String(Wire.Secret());
                            reply=challenge;
                        } else if(challenge!=null && request=="PASS "+challenge+" "+baseline) {
                            if(clock.ElapsedMilliseconds-start>=SampleLimit || Wall()-wallStart>=SampleLimit) break;
                            if(lease==null)
                                lease=ClaudeGuardWfpPaths.OpenClaudeDesktopLease(new Guid("171682d6-b15d-48ec-bac8-58c6976ce5f6"),paths);
                            if(broker.HasExited || proxy.HasExited) break;
                            long now=clock.ElapsedMilliseconds, wallNow=Wall();
                            // A late result cannot resurrect a lease or extend its own freshness.
                            if(now>=until || wallNow>=utc || now-start>=SampleLimit || wallNow-wallStart>=SampleLimit) break;
                            until=now+LeaseWindow; utc=wallNow+LeaseWindow;
                            challenge=null; reply="ACCEPT";
                        } else break;
                        done.Set();
                    }
                    return 20;
                } finally {
                    try { ReleaseLease(ref lease,ref detail); }
                    finally {
                        if(!clean) {
                            try { if(!proxy.HasExited) proxy.Kill(); } catch(Exception) {}
                            try {File.WriteAllText(Path.Combine(directory,"State","supervisor-"+id+".log"),
                                DateTime.UtcNow.ToString("o")+" supervision lost; verify lockdown"+detail);} catch(Exception) {}
                        }
                    }
                }
            }
        }
    }
}
