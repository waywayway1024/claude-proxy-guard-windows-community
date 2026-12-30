// In-memory recording adapter only. No native imports or system WFP access.
    static int ops,abort,close,commit,failedClose;
    static string fault;
    static bool dynamicMode;
    static List<IntPtr> arena = new List<IntPtr>();
    static List<string> calls = new List<string>();
    static IntPtr Alloc(int bytes) {var p=Marshal.AllocHGlobal(bytes);arena.Add(p);return p;}
    static void Reset(string test) {
        foreach(var p in arena) Marshal.FreeHGlobal(p);
        arena.Clear();calls.Clear();ops=abort=close=commit=failedClose=0;fault=test;
    }
    static uint FwpmEngineOpen0(IntPtr s,uint a,IntPtr i,IntPtr session,out IntPtr engine) {
        dynamicMode=session!=IntPtr.Zero && Marshal.ReadInt32(session,32)==1;
        engine=new IntPtr(81);return 0;
    }
    static uint FwpmEngineClose0(IntPtr e){System.Threading.Interlocked.Increment(ref close);if(fault=="Unknown")throw new Exception();if(fault=="Close"){failedClose++;return 5;}return 0;}
    static uint FwpmTransactionBegin0(IntPtr e,uint f){return fault=="Begin"?5u:0u;}
    static uint FwpmTransactionAbort0(IntPtr e){abort++;return 0;}
    static uint FwpmTransactionCommit0(IntPtr e){if(fault=="Commit")return 5;commit++;return 0;}
    static uint FwpmGetAppIdFromFileName0(string path,out IntPtr app){
        app=Alloc(16); IntPtr b=Alloc(1);Marshal.WriteByte(b,(byte)(path.EndsWith("2.exe")?2:1));
        Marshal.WriteInt32(app,1);Marshal.WriteIntPtr(app,8,b);return fault=="Identity"?5u:0u;
    }
    static void FwpmFreeMemory0(ref IntPtr p){p=IntPtr.Zero;}
    static uint FwpmFilterGetByKey0(IntPtr e,ref Guid key,out IntPtr ptr){
        ops++;ptr=IntPtr.Zero;
        if(!dynamicMode || fault=="Missing"+ops)return FilterNotFound;
        if(fault=="Read")return 5;
        IntPtr app;FwpmGetAppIdFromFileName0((ops>2 || fault=="WrongApp")?"2.exe":"1.exe",out app);
        var c=new Condition{FieldKey=AppId,ValueType=ByteBlob,Value=app};
        var cp=Alloc(40);Marshal.StructureToPtr(c,cp,false);
        var f=new Filter{Layer=ConnectLayers[(ops-1)%2],Sublayer=Universal,Flags=Persistent,Action=Block,
            ConditionCount=1,Conditions=cp,WeightType=1,Weight=1};
        if(fault=="NotPersistent")f.Flags=0;
        if(fault=="Action")f.Action=Permit;
        if(fault=="Layer")f.Layer=Guid.Empty;
        if(fault=="Weight")f.Weight=0;
        ptr=Alloc(200);Marshal.StructureToPtr(f,ptr,false);return 0;
    }
    static uint FwpmFilterAdd0(IntPtr e,ref Filter f,IntPtr security,out ulong id){
        id=1;
        if(dynamicMode){
            if(f.Action!=Permit || f.Layer!=ConnectLayers[0] || f.Flags!=0 || f.Weight!=15 ||
               f.Sublayer!=Universal || f.ConditionCount!=4)throw new Exception("permit metadata");
            var fields=new Dictionary<Guid,long>();
            for(int n=0;n<4;n++){
                var c=Marshal.PtrToStructure<Condition>(IntPtr.Add(f.Conditions,n*40));
                if(c.MatchType!=0)throw new Exception("match");fields.Add(c.FieldKey,c.Value.ToInt64());
            }
            var app=Marshal.ReadByte(Marshal.ReadIntPtr(new IntPtr(fields[AppId]),8));
            calls.Add(app+"/"+fields[RemoteAddress]+"/"+fields[RemotePort]+"/"+fields[Protocol]);
        }else{
            if(f.Action!=Block || f.Flags!=Persistent || f.ConditionCount!=1)throw new Exception("block");
            calls.Add("add"+Array.IndexOf(ConnectLayers,f.Layer));
        }
        return fault=="Add"+calls.Count?5u:0u;
    }
    static uint FwpmFilterDeleteByKey0(IntPtr e,ref Guid key){
        calls.Add("remove");return fault=="Remove"?5u:0u;
    }
    static void Require(bool ok,string test){if(!ok)throw new Exception(test);}
    public static void RunOffline(string a,string b){
        Guid policy=Guid.NewGuid();var paths=new[]{a,b,a};
        try {
            Reset("");
            var lease=OpenClaudeDesktopLease(policy,paths);
            Require(ops==4 && commit==1 && abort==0 && close==0 && calls.Count==4,"grant");
            foreach(int app in new[]{1,2})foreach(int port in new[]{27897,8001})
                Require(calls.Contains(app+"/2130706433/"+port+"/6"),"conditions");
            lease.Dispose(); lease.Dispose(); Require(close==1,"idempotent");
            Console.WriteLine("PASS dynamic grant: 2 apps, 4 dual-stack checks, TCP 127.0.0.1 ports 27897 and 8001 only, close once");
            Reset("");
            using(OpenPinnedIPv4Lease(policy,new[]{a},System.Net.IPAddress.Parse("192.0.2.7"),443))
                Require(calls.Count==1 && calls[0]=="1/3221225991/443/6","ingress");
            Console.WriteLine("PASS pinned synthetic ingress");
            foreach(string mode in new[]{"Begin","Identity","Missing1","Missing2","Missing3","Missing4","WrongApp","Read","NotPersistent","Layer","Action","Weight","Add1","Add2","Add3","Add4","Commit"}){
                Reset(mode);bool denied=false;
                try{using(OpenClaudeDesktopLease(policy,paths)){}}
                catch(InvalidOperationException){denied=true;}
                Require(denied && commit==0 && close==1 && abort==(mode=="Begin"?0:1),mode);
            }
            Console.WriteLine("PASS 17 grant failures rejected, no successful commit");
            foreach(string mode in new[]{"","Add1","Add2","Remove","Commit"}){
                Reset(mode);bool denied=false;
                try{Replace(policy,new[]{a},new[]{b});}catch(InvalidOperationException){denied=true;}
                Require(close==1 && denied==(mode!="") && commit==(denied?0:1) && abort==(denied?1:0), "replace "+mode);
                if(!denied)Require(String.Join(",",calls)=="add0,add1,remove,remove","order");
            }
            Console.WriteLine("PASS replace order and 4 failure rollbacks requested");
            foreach(string mode in new[]{"Close","Unknown"}){
                Reset(mode);
                var handle=(ProxyLease)OpenClaudeDesktopLease(policy,paths);
                int raised=0;
                System.Threading.Tasks.Parallel.For(0,32,delegate(int index){
                    try{handle.Dispose();}
                    catch(InvalidOperationException ex){
                        if(ex.Message.Contains(mode=="Close"?"0x00000005":"unconfirmed"))
                            System.Threading.Interlocked.Increment(ref raised);
                    }
                });
                Require(raised==32 && close==1 && handle.IsClosed,mode);
                Console.WriteLine("PASS {0}: all 32 calls failed, one native attempt",mode);
            }
            Reset("Close");
            var ingress=OpenPinnedIPv4Lease(policy,new[]{a},System.Net.IPAddress.Parse("192.0.2.7"),443);
            try{ingress.Dispose();throw new Exception("Ingress silently released");}
            catch(InvalidOperationException ex){Require(ex.Message.Contains("0x00000005") && close==1,"ingress close");}
            Console.WriteLine("PASS pinned ingress close failure");
        }finally{Reset("");}
    }
