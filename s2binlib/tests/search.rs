use object::{File, Object, ObjectSection, ObjectSymbol};
use s2binlib::{FuncRef, FuncSearch, RefKind, S2BinLib};

fn check(os: &str, file: &str) {
    let path = format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(&path).unwrap();
    let object = File::parse(&*data).unwrap();
    let address = |name: &str| {
        let export = object.exports().unwrap().into_iter().find(|e| e.name() == name.as_bytes());
        export.map(|e| e.address()).or_else(|| {
            object.dynamic_symbols().find(|s| s.name() == Ok(name)).map(|s| s.address())
        })
    };

    let mut library = S2BinLib::new(".", "csgo", os);
    library.set_custom_binary_path("server", &path, os).unwrap();
    library.load_binary("server");

    let refs = |kind, values: &[&'static str]| -> Vec<FuncRef<'static>> {
        values.iter().map(|value| FuncRef { kind, value }).collect()
    };
    let with_refs = |kind, values: &[&'static str]| FuncSearch { refs: refs(kind, values), ..Default::default() };
    let with_argument = |value, callers: &[&'static str]| FuncSearch {
        arguments: refs(RefKind::String, &[value]),
        callers: callers.iter().map(|c| with_refs(RefKind::String, &[c])).collect(),
        ..Default::default()
    };
    let mut expect = |searches: &[FuncSearch], names: &[&str]| {
        let mut expected: Vec<u64> = names.iter().map(|n| address(n).unwrap()).collect();
        expected.sort();
        assert_eq!(library.find_funcs_by_search_rva("server", searches).unwrap(), expected, "{os} {searches:?}");
    };

    // Only the exact string, not the ones that contain it.
    expect(&[with_refs(RefKind::String, &["Input"])], &["UsesInput"]);
    expect(&[with_refs(RefKind::String, &["AcceptInput", "Input is longer"])], &["UsesLongerStrings"]);
    expect(&[with_refs(RefKind::String, &["AcceptInput", "Input"])], &[]);

    // Users of the convar, without the function that registers it.
    expect(&[with_refs(RefKind::ConVar, &["sv_test"])], &["UsesConVar", "UsesBothConVars"]);
    expect(&[with_refs(RefKind::ConVar, &["sv_test", "sv_other"])], &["UsesBothConVars"]);
    expect(&[with_refs(RefKind::ConCommand, &["cmd_test"])], &["CommandHandler"]);

    // Arguments in registers, on the stack and of tail calls.
    expect(&[with_argument("Explode", &[])], &["Fire", "Log"]);
    expect(&[with_argument("Explode", &["caller"])], &["Fire"]);
    expect(&[with_argument("Explode", &["missing", "caller"])], &["Fire"]);
    expect(&[with_argument("Explode", &["missing"])], &[]);
    expect(&[with_argument("fifth argument", &[])], &["Spawn"]);
    expect(&[with_argument("Tail", &[])], &["Fire"]);

    // The first alternative with a single match wins.
    expect(
        &[
            with_refs(RefKind::String, &["missing"]),
            with_refs(RefKind::ConVar, &["sv_test"]),
            with_refs(RefKind::String, &["Input"]),
        ],
        &["UsesInput"],
    );

    // Callees, in code order, with imports skipped.
    let called = |base: FuncSearch<'static>, after: &[&'static str], wanted: &[&'static str]| FuncSearch {
        refs: refs(RefKind::String, wanted),
        call_bases: vec![base],
        after: refs(RefKind::String, after),
        ..Default::default()
    };
    let chain = || with_refs(RefKind::String, &["chain"]);
    expect(&[called(chain(), &[], &[])], &["UsesInput"]);
    expect(&[called(chain(), &["chain"], &[])], &["Log"]);
    expect(&[called(chain(), &[], &["Input"])], &["UsesInput"]);
    expect(&[called(called(chain(), &[], &["Input"]), &[], &[])], &["Log"]);
    expect(&[called(with_refs(RefKind::String, &["missing"]), &[], &[])], &[]);
    expect(&[called(chain(), &["missing"], &[])], &[]);

    // A string passed to a thunk, which jumps on to the function that is wanted.
    let thunk = called(chain(), &["thunk argument"], &[]);
    expect(&[thunk.clone()], &["Thunk"]);
    expect(&[called(thunk, &[], &[])], &["Target"]);

    if os == "linux" {
        expect(&[with_refs(RefKind::VTable, &["Thing"])], &["MakeThing"]);
    }
    // Functions of one vtable. The symbols are mangled, so compare with what the string alone finds.
    {
        let search = |vfunc: Option<&'static str>| {
            let mut search = with_refs(RefKind::String, &["filtered"]);
            search.refs.extend(vfunc.map(|value| FuncRef { kind: RefKind::VFunc, value }));
            search
        };
        let mut find = |vfunc| library.find_funcs_by_search_rva("server", &[search(vfunc)]).unwrap();
        let both = find(None);
        assert_eq!(both.len(), 2, "{os}");
        let primary = find(Some("Client@Named"));
        let secondary = find(Some("Client@Filter"));
        assert!(primary.len() == 1 && secondary.len() == 1 && primary != secondary, "{os} {primary:x?} {secondary:x?}");
        // MSVC emits no vtable for a class that is only ever a base.
        if os == "linux" {
            assert_eq!(secondary, find(Some("Filter")), "{os}");
        }
        assert_eq!(find(Some("Client")), both, "{os}");
        assert!(find(Some("Client@Tag")).is_empty(), "{os}");
        assert!(find(Some("Client@Missing")).is_empty(), "{os}");
    }

    assert!(library.find_funcs_by_search_rva("server", &[FuncSearch::default()]).is_err());
}

#[test]
fn function_start_of_an_address_without_file_bytes() {
    let path = format!("{}/tests/fixtures/search.dll", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(&path).unwrap();
    let object = File::parse(&*data).unwrap();
    let section = object.sections().find(|s| s.file_range().is_some_and(|(_, size)| size < s.size())).unwrap();

    let mut library = S2BinLib::new(".", "csgo", "windows");
    library.set_custom_binary_path("server", &path, "windows").unwrap();
    library.load_binary("server");
    assert!(library.find_func_start_rva("server", section.address() + section.size() - 1).is_err());
}

#[test]
fn finds_functions_in_pe() {
    check("windows", "search.dll");
}

#[test]
fn finds_functions_in_elf() {
    check("linux", "search.so");
}
