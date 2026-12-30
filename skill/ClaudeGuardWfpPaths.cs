using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class ClaudeGuardWfpPaths
{
    private const uint FilterNotFound = 0x80320003;
    private const uint Persistent = 1;
    private const uint ByteBlob = 12;
    private const uint Block = 0x1001;
    private const uint Permit = 0x1002;
    private const ulong BlockWeight = 1;
    private const ulong PermitWeight = 15;
    private static readonly Guid RemoteAddress = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    private static readonly Guid AppId = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid Universal = new Guid("eebecc03-ced4-4380-819a-2734397b2b74");
    private static readonly Guid[] ConnectLayers = {
        new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"),
        new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
    };

    private sealed class EngineHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal uint? CloseStatus;
        internal EngineHandle(IntPtr engine) : base(true) { SetHandle(engine); }

        protected override bool ReleaseHandle()
        {
            // SafeHandle does not surface a false return to Dispose. Never throw on finalization.
            try { CloseStatus = FwpmEngineClose0(handle); return CloseStatus == 0; }
            catch (Exception) { return false; }
        }
    }

    public sealed class ProxyLease : IDisposable
    {
        private readonly EngineHandle engine;
        internal ProxyLease(IntPtr value) { engine = new EngineHandle(value); }
        public bool IsClosed { get { return engine.IsClosed; } }
        public bool IsInvalid { get { return engine.IsInvalid; } }

        public void Dispose()
        {
            // Serialize callers and replay the original outcome without retrying a raw handle.
            lock (engine)
            {
                engine.Dispose();
                if (!engine.CloseStatus.HasValue)
                    throw new InvalidOperationException("WFP lease release unconfirmed.");
                uint status = engine.CloseStatus.Value;
                if (status != 0)
                {
                    var failure = new InvalidOperationException("WFP lease release failed: 0x" + status.ToString("X8"));
                    failure.Data["WfpCloseStatus"] = status;
                    throw failure;
                }
            }
        }
    }

    // Native FWPM_*0 layouts on 64-bit Windows.
    [StructLayout(LayoutKind.Explicit, Size = 72)]
    private struct Session
    {
        [FieldOffset(32)] public uint Flags;
    }
    [StructLayout(LayoutKind.Explicit, Size = 40)]
    private struct Condition
    {
        [FieldOffset(0)] public Guid FieldKey;
        [FieldOffset(16)] public uint MatchType;
        [FieldOffset(24)] public uint ValueType;
        [FieldOffset(32)] public IntPtr Value;
    }

    [StructLayout(LayoutKind.Explicit, Size = 200)]
    private struct Filter
    {
        [FieldOffset(0)] public Guid Key;
        [FieldOffset(16)] public IntPtr Name;
        [FieldOffset(32)] public uint Flags;
        [FieldOffset(64)] public Guid Layer;
        [FieldOffset(80)] public Guid Sublayer;
        [FieldOffset(96)] public uint WeightType;
        [FieldOffset(104)] public ulong Weight;
        [FieldOffset(112)] public uint ConditionCount;
        [FieldOffset(120)] public IntPtr Conditions;
        [FieldOffset(128)] public uint Action;
    }

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineOpen0(IntPtr server, uint authService, IntPtr identity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(string path, out IntPtr appId);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr security, out ulong id);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr memory);

    // The caller supplies only paths discovered in the installed Claude package,
    // and retains the previously protected paths until this transaction succeeds.
    public static void Replace(Guid policy, string[] previousPaths, string[] currentPaths)
    {
        ValidatePolicy(policy);

        var previous = Normalize(previousPaths);
        var current = Normalize(currentPaths);
        IntPtr engine;
        Check("Open WFP engine", FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, IntPtr.Zero, out engine));
        try
        {
            Check("Begin WFP transaction", FwpmTransactionBegin0(engine, 0));
            try
            {
                foreach (string path in current)
                {
                    if (!File.Exists(path))
                        throw new FileNotFoundException("Protected executable does not exist.", path);

                    foreach (Guid layer in ConnectLayers)
                        EnsureBlock(engine, FilterKey(policy, layer, path), layer, path, true);
                }

                foreach (string path in previous)
                {
                    if (current.Contains(path))
                        continue;
                    foreach (Guid layer in ConnectLayers)
                    {
                        Guid key = FilterKey(policy, layer, path);
                        uint result = FwpmFilterDeleteByKey0(engine, ref key);
                        if (result != FilterNotFound)
                            Check("Remove previous WFP block", result);
                    }
                }
                Check("Commit WFP transaction", FwpmTransactionCommit0(engine));
            }
            catch
            {
                FwpmTransactionAbort0(engine);
                throw;
            }
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }

    // The lease stays alive with its watchdog. WFP removes its filters if that process exits.
    public static IDisposable OpenProxyLease(Guid policy, string[] paths)
    {
        return OpenProxyLease(policy, paths, 17897);
    }

    public static IDisposable OpenPinnedIPv4Lease(Guid policy, string[] paths, System.Net.IPAddress address, ushort port)
    {
        if (address == null || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || port == 0)
            throw new ArgumentException("A numeric IPv4 address and a nonzero port are required.");

        byte[] bytes = address.GetAddressBytes();
        uint hostOrder = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        return OpenProxyLease(policy, paths, hostOrder, port);
    }

    public static IDisposable OpenClaudeDesktopLease(Guid policy, string[] paths)
    {
        return OpenProxyLease(policy, paths, 0x7f000001, 27897, 8001);
    }

    private static IDisposable OpenProxyLease(Guid policy, string[] paths, ushort port)
    {
        return OpenProxyLease(policy, paths, 0x7f000001, port);
    }

    private static IDisposable OpenProxyLease(Guid policy, string[] paths, uint address, params ushort[] ports)
    {
        ValidatePolicy(policy);
        var current = Normalize(paths);
        if (current.Count == 0)
            throw new ArgumentException("At least one protected executable is required.", "paths");

        var session = new Session { Flags = 1 };
        IntPtr sessionData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Session)));
        IntPtr engine = IntPtr.Zero;
        try
        {
            Marshal.StructureToPtr(session, sessionData, false);
            Check("Open WFP lease session", FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, sessionData, out engine));
            Check("Begin WFP lease transaction", FwpmTransactionBegin0(engine, 0));
            try
            {
                foreach (string path in current)
                {
                    foreach (Guid layer in ConnectLayers)
                        EnsureBlock(engine, FilterKey(policy, layer, path), layer, path, false);
                    foreach (ushort port in ports)
                        AddProxyPermit(engine, path, port, address);
                }
                Check("Commit WFP lease transaction", FwpmTransactionCommit0(engine));
            }
            catch
            {
                FwpmTransactionAbort0(engine);
                throw;
            }

            var lease = new ProxyLease(engine);
            engine = IntPtr.Zero;
            return lease;
        }
        finally
        {
            if (engine != IntPtr.Zero)
                FwpmEngineClose0(engine);
            Marshal.FreeHGlobal(sessionData);
        }
    }

    private static void AddProxyPermit(IntPtr engine, string path, ushort port, uint address)
    {
        IntPtr app;
        Check("Resolve WFP application ID", FwpmGetAppIdFromFileName0(path, out app));
        try
        {
            var conditions = new[] {
                new Condition { FieldKey = AppId, ValueType = ByteBlob, Value = app },
                new Condition { FieldKey = RemoteAddress, ValueType = 3, Value = new IntPtr((long)address) },
                new Condition { FieldKey = RemotePort, ValueType = 2, Value = new IntPtr(port) },
                new Condition { FieldKey = Protocol, ValueType = 1, Value = new IntPtr(6) }
            };
            AddFilter(engine, Guid.NewGuid(), ConnectLayers[0], 0, PermitWeight, Permit,
                "Claude Proxy Guard temporary proxy permit", conditions);
        }
        finally
        {
            FwpmFreeMemory0(ref app);
        }
    }

    private static void ValidatePolicy(Guid policy)
    {
        if (IntPtr.Size != 8)
            throw new PlatformNotSupportedException("Claude Guard requires 64-bit Windows.");
        if (policy == Guid.Empty)
            throw new ArgumentException("A dedicated policy identifier is required.", "policy");
    }

    private static HashSet<string> Normalize(string[] paths)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string path in paths)
        {
            if (String.IsNullOrWhiteSpace(path) || path.Length < 4 ||
                !Char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
                !String.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Expected an absolute local executable path.", "paths");
            result.Add(Path.GetFullPath(path));
        }
        return result;
    }

    private static Guid FilterKey(Guid policy, Guid layer, string path)
    {
        using (var sha = SHA256.Create())
        {
            byte[] digest = sha.ComputeHash(Encoding.UTF8.GetBytes(
                "ClaudeProxyGuardCommunity/WfpBlock/" + policy.ToString("N") + "/" + layer.ToString("N") + "/" + path.ToUpperInvariant()));
            var bytes = new byte[16];
            Array.Copy(digest, bytes, bytes.Length);
            return new Guid(bytes);
        }
    }

    private static void EnsureBlock(IntPtr engine, Guid key, Guid layer, string path, bool createIfMissing)
    {
        IntPtr expectedApp;
        Check("Resolve WFP application ID", FwpmGetAppIdFromFileName0(path, out expectedApp));
        try
        {
            IntPtr existing;
            uint lookup = FwpmFilterGetByKey0(engine, ref key, out existing);
            if (lookup == 0)
            {
                try
                {
                    Filter current = Marshal.PtrToStructure<Filter>(existing);
                    if ((current.Flags & Persistent) == 0 || current.Layer != layer ||
                        current.Sublayer != Universal || current.Action != Block || current.ConditionCount != 1 ||
                        current.WeightType != 1 || current.Weight != BlockWeight)
                        throw new InvalidOperationException("Unexpected WFP filter for " + path + " (flags: " + current.Flags + ").");
                    Condition condition = Marshal.PtrToStructure<Condition>(current.Conditions);
                    if (condition.FieldKey != AppId || condition.MatchType != 0 || condition.ValueType != ByteBlob ||
                        !SameAppId(condition.Value, expectedApp))
                        throw new InvalidOperationException("Unexpected WFP application condition for " + path);
                    return;
                }
                finally
                {
                    FwpmFreeMemory0(ref existing);
                }
            }
            if (lookup != FilterNotFound)
                Check("Read WFP block", lookup);

            if (!createIfMissing)
                throw new InvalidOperationException("Persistent WFP block missing for " + path);
            AddFilter(engine, key, layer, Persistent, BlockWeight, Block, "Claude Proxy Guard persistent path block",
                new[] { new Condition { FieldKey = AppId, ValueType = ByteBlob, Value = expectedApp } });
        }
        finally
        {
            FwpmFreeMemory0(ref expectedApp);
        }
    }

    private static void AddFilter(IntPtr engine, Guid key, Guid layer, uint flags, ulong weight,
        uint action, string name, Condition[] conditions)
    {
        int size = Marshal.SizeOf(typeof(Condition));
        IntPtr data = Marshal.AllocHGlobal(size * conditions.Length);
        IntPtr label = Marshal.StringToHGlobalUni(name);
        try
        {
            for (int i = 0; i < conditions.Length; i++)
                Marshal.StructureToPtr(conditions[i], IntPtr.Add(data, size * i), false);

            var filter = new Filter {
                Key = key, Name = label, Flags = flags, Layer = layer, Sublayer = Universal,
                WeightType = 1, Weight = weight, ConditionCount = (uint)conditions.Length,
                Conditions = data, Action = action
            };
            ulong id;
            Check("Add WFP filter: " + name, FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out id));
        }
        finally
        {
            Marshal.FreeHGlobal(label);
            Marshal.FreeHGlobal(data);
        }
    }

    private static bool SameAppId(IntPtr first, IntPtr second)
    {
        int bytes = Marshal.ReadInt32(first);
        if (bytes != Marshal.ReadInt32(second))
            return false;
        IntPtr firstData = Marshal.ReadIntPtr(first, IntPtr.Size);
        IntPtr secondData = Marshal.ReadIntPtr(second, IntPtr.Size);
        for (int i = 0; i < bytes; i++)
        {
            if (Marshal.ReadByte(firstData, i) != Marshal.ReadByte(secondData, i))
                return false;
        }
        return true;
    }

    private static void Check(string operation, uint result)
    {
        if (result != 0)
            throw new InvalidOperationException(operation + " failed: 0x" + result.ToString("X8"));
    }
}
