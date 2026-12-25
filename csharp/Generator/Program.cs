using System.Reflection;
using System.Text.RegularExpressions;

const string source = "s2binlib_binding/src/compat/s2binlib004.rs";
const string output = "target/csharp/NativeS2BinLib.cs";
var methods = Parse(File.ReadAllText(source));
using var template = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("Wrapper")!);
var code = template.ReadToEnd()
    .Replace("        // {{fields}}", string.Join("\n", methods.Select(Field)))
    .Replace("    // {{methods}}", string.Join("\n\n", methods.Select(Wrapper)));
Directory.CreateDirectory(Path.GetDirectoryName(output)!);
File.WriteAllText(output, code.ReplaceLineEndings("\n"));
Console.WriteLine($"Generated {methods.Count} S2BINLIB004 methods in {output}");

// Use repr(C) declaration order, NOT the C++ header or Rust initializer order.
// This deliberately parses only the binding's flat extern-C function pointer grammar.
// Reject unknown fields instead of skipping a slot and shifting every later method.
static List<Method> Parse(string rust)
{
    rust = Regex.Replace(rust, @"//[^\n]*", "");
    rust = Regex.Replace(rust, @"\s+", " ");
    if (!rust.Contains("#[repr(C)] pub struct S2BinLib004 { pub vtable: *const S2BinLib004VTable,") ||
        !rust.Contains("pub type PatternScanCallback = unsafe extern \"C\" fn(index: usize, address: *mut c_void, user_data: *mut c_void);"))
        throw new InvalidDataException("Unexpected object layout or callback ABI.");

    var body = Regex.Match(rust, @"#\[repr\(C\)\] pub struct S2BinLib004VTable \{([^{}]+)\}").Groups[1].Value;
    var field = new Regex(@"\Gpub (\w+): unsafe extern ""C"" fn\(([^()]*)\) -> i32,\s*");
    var methods = new List<Method>();
    int position = 0;
    body = body.Trim();
    while (position < body.Length)
    {
        var match = field.Match(body, position);
        if (!match.Success) throw new InvalidDataException($"Unexpected vtable field near {body[position..Math.Min(position + 90, body.Length)]}");
        position += match.Length;
        var args = match.Groups[2].Value.Trim().TrimEnd(',').Split(',', StringSplitOptions.TrimEntries)
            .Select(arg => arg.Split(": ", 2) is [var name, var type]
                ? new Param(name, type) : throw new InvalidDataException(arg)).ToArray();
        if (args[0] is not { Name: "this", Type: "*mut S2BinLib004" or "*const S2BinLib004" })
            throw new InvalidDataException($"Invalid self parameter: {args[0]}");
        methods.Add(new Method(Pascal(match.Groups[1].Value), args[1..]));
    }
    if (methods.Count == 0 || methods[0].Name != "Initialize" || !methods.Any(m => m.Name == "Destroy"))
        throw new InvalidDataException("Missing S2BINLIB004 vtable or lifecycle methods.");
    return methods;
}

static string Pascal(string name) => string.Concat(name.Split('_').Select(x => char.ToUpperInvariant(x[0]) + x[1..]));

static string Native(string type) => type switch
{
    "*const c_char" or "*mut c_char" or "*mut u8" => "byte*",
    "*const c_void" or "*mut c_void" => "nint",
    "*mut *mut c_void" => "nint*",
    "u64" => "ulong",
    "*mut u64" => "ulong*",
    "usize" => "nuint",
    "*mut usize" => "nuint*",
    "*const S2FuncSearch" => "S2FuncSearch*",
    "PatternScanCallback" => "delegate* unmanaged[Cdecl]<nuint, nint, nint, void>",
    _ => throw new InvalidDataException($"Unsupported Rust ABI type: {type}")
};

static string Field(Method method, int slot)
{
    var types = method.Args.Select(p => Native(p.Type)).Prepend("nint").Append("int");
    return $"        public delegate* unmanaged[Cdecl]<{string.Join(", ", types)}> {method.Name}; // {slot}";
}

// Keep the public argument names used by SwiftlyS2, including named out arguments.
static string ManagedName(string method, Param arg)
{
    if (arg.Name == "result") return (method, arg.Type) switch
    {
        ("GetModuleBaseAddress", _) => "baseAddress",
        (_, "*mut usize") => "count",
        (_, _) when method.StartsWith("FindNetworkvar", StringComparison.Ordinal) => "index",
        (_, "*mut u64") => method.StartsWith("FindCall", StringComparison.Ordinal) ? "calleeRva" : "funcRva",
        (_, _) when method.EndsWith("Rva", StringComparison.Ordinal) => "rva",
        _ => method.StartsWith("FindCall", StringComparison.Ordinal) ? "calleeAddress" : "address"
    };
    string name = arg.Name switch
    {
        "binary_name" => "binary",
        "string" => "value",
        "class1_name" => "class1",
        "class2_name" => "class2",
        "buffer" when arg.Type == "*mut c_char" => method == "GetBinaryPath" ? "path" : "vtableName",
        "result_out" => "signature",
        _ => Pascal(arg.Name.EndsWith("_out", StringComparison.Ordinal) ? arg.Name[..^4] : arg.Name)
    };
    return char.ToLowerInvariant(name[0]) + name[1..];
}

static string Wrapper(Method method)
{
    List<string> parameters = [], before = ["using var scope = new CallScope(this);"], pins = [], after = [];
    List<string> args = ["_self"];
    var inputs = method.Args;
    for (int i = 0; i < inputs.Length; ++i)
    {
        var p = inputs[i];
        var name = ManagedName(method.Name, p);
        var type = Native(p.Type);
        void Consume(string expected, string rustType)
        {
            if (++i >= inputs.Length || inputs[i] != new Param(expected, rustType))
                throw new InvalidDataException($"{method.Name}: expected {expected}: {rustType} after {p.Name}");
        }
        switch (p.Type)
        {
            case "*const c_char":
                parameters.Add($"string {name}");
                pins.Add($"fixed (byte* {name}Ptr = Utf8({name}))");
                args.Add(name + "Ptr");
                break;
            case "*mut c_char":
                Consume(p.Name + "_size", "usize");
                parameters.Add($"out string {name}");
                before.Add($"Span<byte> {name}Bytes = stackalloc byte[4096];");
                pins.Add($"fixed (byte* {name}Ptr = {name}Bytes)");
                args.Add(name + "Ptr");
                args.Add($"(nuint){name}Bytes.Length");
                after.Add($"{name} = status >= 0 ? Decode({name}Bytes) : string.Empty;");
                break;
            case "*mut u8":
            case "*mut *mut c_void" when p.Name == "buffer":
                Consume(p.Name + "_size", "usize");
                parameters.Add($"Span<{type[..^1]}> {name}");
                pins.Add($"fixed ({type} {name}Ptr = {name})");
                args.Add(name + "Ptr");
                args.Add(type == "byte*" ? $"(nuint){name}.Length" : $"checked((nuint){name}.Length * (nuint)sizeof(nint))");
                break;
            case "*mut *mut c_void" or "*mut usize" or "*mut u64":
                var element = type[..^1];
                parameters.Add($"out {(element == "nuint" ? "int" : element)} {name}");
                before.Add($"{element} {name}Value = 0;");
                args.Add($"&{name}Value");
                after.Add(element == "nuint" ? $"{name} = checked((int){name}Value);" : $"{name} = {name}Value;");
                break;
            case "PatternScanCallback":
                Consume("user_data", "*mut c_void");
                parameters.Add($"Func<int, nint, bool> {name}");
                before.Add($"using var scan = new ScanState({name});");
                args.Add("&OnMatch");
                args.Add("scan.Data");
                after.Add("scan.Error?.Throw();");
                break;
            case "usize" when p.Name == "vfunc_index":
                parameters.Add($"int {name}");
                args.Add($"checked((nuint){name})");
                break;
            case "*const c_void" or "*mut c_void" or "u64" or "usize" or "*const S2FuncSearch":
                parameters.Add($"{type} {name}");
                args.Add(name);
                break;
            default: throw new InvalidDataException($"Unsupported argument {p} in {method.Name}");
        }
    }
    List<string> lines = [];
    if (method.Name == "Destroy")
    {
        lines.Add("    /// <summary>Only call for an instance you own. Never destroy the host's shared instance.</summary>");
        after.Add("if (status == 0) { _self = 0; _vtable = null; }");
    }
    lines.Add($"    public int {method.Name}({string.Join(", ", parameters)})");
    lines.Add("    {");
    lines.AddRange(before.Concat(pins).Select(x => "        " + x));
    var indent = pins.Count == 0 ? "        " : "            ";
    if (pins.Count > 0) lines.Add("        {");
    var call = $"_vtable->{method.Name}({string.Join(", ", args)});";
    if (after.Count == 0) lines.Add(indent + "return " + call);
    else
    {
        lines.Add(indent + "int status = " + call);
        lines.AddRange(after.Select(x => indent + x));
        lines.Add(indent + "return status;");
    }
    if (pins.Count > 0) lines.Add("        }");
    lines.Add("    }");
    return string.Join("\n", lines);
}

internal record Param(string Name, string Type);
internal record Method(string Name, Param[] Args);
