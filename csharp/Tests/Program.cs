using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using S2BinLib;

internal static unsafe class Program
{
    private static void Check(bool ok, string label)
    {
        if (!ok) throw new Exception(label);
        Console.WriteLine($"PASS {label}");
    }

    private static void Throws<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new Exception($"Expected {typeof(T).Name}");
    }

    private static void Main(string[] args)
    {
        var api = new NativeS2BinLib();
        Throws<InvalidOperationException>(() => api.UnloadAllBinaries());
        Throws<ArgumentNullException>(() => api.Init(0));
        nint* table = stackalloc nint[67];
        table[20] = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, byte*, delegate* unmanaged[Cdecl]<nuint, nint, nint, void>, nint, int>)&Scan;
        table[39] = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, nint, nint*, nuint, int>)&Xrefs;
        table[47] = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, ulong, ulong*, int>)&Start;
        table[61] = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, ulong, byte*, nuint, int>)&Signature;
        nint instance = (nint)table;
        api.Init((nint)(&instance));
        Check(api.FindFuncStartRva("测试", 17, out var rva) == 0 && rva == 18, "Rust slot 47 + UTF-8 + out");
        Check(api.MakeSigRva("test", 0, out var sig) == 2 && sig == "AB", "positive string length");
        Span<nint> buffer = stackalloc nint[3];
        Check(api.GetXrefsCached("test", 0, buffer) == 1 && buffer[0] == 42, "span capacity in bytes");
        int count = 0;
        Check(api.PatternScanAllRva("test", "AB", (i, addr) => { count++; return true; }) == 0 && count == 1, "callback early stop");
        Throws<FormatException>(() => api.PatternScanAllRva("test", "AB", (_, _) => throw new FormatException()));
        Throws<InvalidOperationException>(() => api.PatternScanAllRva("test", "AB", (_, _) => api.Destroy() == 0));
        if (args.Length == 0) return;

        nint library = NativeLibrary.Load(Path.GetFullPath(args[0]));
        try
        {
            var create = (delegate* unmanaged[Cdecl]<byte*, nint>)NativeLibrary.GetExport(library, "S2BinLib_CreateInterface");
            fixed (byte* version = "S2BINLIB004"u8)
                api.Init(create(version));
            try
            {
                Check(api.InitializeWithOs(Environment.CurrentDirectory, "csgo", "linux") == 0, "native initialize");
                string path = Path.GetFullPath("测试.so");
                Check(api.SetCustomBinaryPath("sample", path, "linux") == 0 && api.GetBinaryPath("sample", out var actual) == 0 && actual == path, "native path round trip");
                Check(api.IsBinaryLoaded("sample") == 0, "native is loaded");
            }
            finally { Check(api.Destroy() == 0, "native destroy"); }
            Throws<InvalidOperationException>(() => api.UnloadAllBinaries());
        }
        finally { NativeLibrary.Free(library); }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Scan(nint self, byte* name, byte* pattern, delegate* unmanaged[Cdecl]<nuint, nint, nint, void> callback, nint data)
    {
        callback(0, 10, data);
        callback(1, 11, data);
        return 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Xrefs(nint self, byte* name, nint target, nint* buffer, nuint bytes)
    {
        buffer[0] = 42;
        return bytes == 3 * (nuint)sizeof(nint) ? 1 : -4;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Start(nint self, byte* name, ulong rva, ulong* result)
    {
        *result = rva + 1;
        return Marshal.PtrToStringUTF8((nint)name) == "测试" ? 0 : -1;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Signature(nint self, byte* name, ulong rva, byte* buffer, nuint size)
    {
        "AB\0"u8.CopyTo(new Span<byte>(buffer, checked((int)size)));
        return 2;
    }
}
