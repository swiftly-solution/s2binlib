/************************************************************************************
 *  S2BinLib - A static library that helps resolving memory from binary file
 *  and map to absolute memory address, targeting source 2 game engine.
 *  Copyright (C) 2025-2026  samyyc
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <https://www.gnu.org/licenses/>.
 ***********************************************************************************/

//! Finds functions by what they reference (strings, convars, concommands, vtables),
//! by the arguments they are called with or by who calls them, instead of by their bytes.

use std::collections::{BTreeSet, HashMap};

use anyhow::{Result, bail};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, OpAccess,
    OpKind, Register,
};
use object::{Object, ObjectSection};

use crate::{
    BaseClassInfo, BaseClassModel, S2BinLib, VTableModel, find_pattern_simd, is_executable,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    /// Exact, null-terminated string.
    String,
    /// Global convar object, looked up through its registration.
    ConVar,
    /// Handler of the concommand, looked up through its registration.
    ConCommand,
    /// Vtable by class name, `Outer::Inner` for nested classes.
    VTable,
    /// Virtual function in a vtable of the class. `Class@Base` limits it to the vtable of that base.
    VFunc,
}

#[derive(Debug, Clone, Copy)]
pub struct FuncRef<'s> {
    pub kind: RefKind,
    pub value: &'s str,
}

/// A function has to satisfy every condition.
#[derive(Debug, Clone, Default)]
pub struct FuncSearch<'s> {
    /// Referenced inside the function.
    pub refs: Vec<FuncRef<'s>>,
    /// Passed to the function by a caller.
    pub arguments: Vec<FuncRef<'s>>,
    /// Limits `arguments` to calls made by these functions. The first alternative that matches is used.
    pub callers: Vec<FuncSearch<'s>>,
    /// The function has to be called by these ones: from each, the first call or tail call to a
    /// function satisfying `refs` and `arguments` is taken. The first alternative that matches is used.
    pub call_bases: Vec<FuncSearch<'s>>,
    /// Only calls that follow the first use of these in a `call_bases` function count.
    pub after: Vec<FuncRef<'s>>,
}

impl FuncSearch<'_> {
    fn uses_vfunc(&self) -> bool {
        (self.refs.iter().chain(&self.arguments).chain(&self.after)).any(|r| r.kind == RefKind::VFunc)
            || self.callers.iter().chain(&self.call_bases).any(Self::uses_vfunc)
    }
}

/// Address range of (a part of) the function that begins at `start`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FuncRange {
    begin: u64,
    end: u64,
    start: u64,
}

struct Section {
    begin: u64,
    end: u64,
    file_offset: u64,
    executable: bool,
    /// Holds the stubs of imported functions.
    imports: bool,
}

struct Image<'d> {
    data: &'d [u8],
    sections: Vec<Section>,
}

impl<'d> Image<'d> {
    fn new(data: &'d [u8]) -> Result<Self> {
        let sections = object::File::parse(data)?
            .sections()
            .filter_map(|section| {
                let (file_offset, size) = section.file_range()?;
                // Sections without an address (.comment, .shstrtab...) are not mapped.
                (section.address() != 0 && file_offset + size <= data.len() as u64).then(|| Section {
                    begin: section.address(),
                    end: section.address() + size,
                    file_offset,
                    executable: is_executable(section.flags()),
                    imports: section.name().is_ok_and(|n| n.starts_with(".plt")),
                })
            })
            .collect();
        Ok(Self { data, sections })
    }

    fn section(&self, rva: u64) -> Option<&Section> {
        self.sections.iter().find(|s| rva >= s.begin && rva < s.end)
    }

    fn is_code(&self, rva: u64) -> bool {
        self.section(rva).is_some_and(|s| s.executable)
    }

    fn is_import(&self, rva: u64) -> bool {
        self.section(rva).is_some_and(|s| s.imports)
    }

    /// Bytes from `rva` to the end of its section.
    fn bytes(&self, rva: u64) -> Option<&'d [u8]> {
        let s = self.section(rva)?;
        let end = (s.file_offset + s.end - s.begin) as usize;
        self.data.get((s.file_offset + rva - s.begin) as usize..end)
    }

    fn u32(&self, rva: u64) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(rva)?.get(..4)?.try_into().ok()?))
    }

    fn string(&self, rva: u64) -> Option<&'d [u8]> {
        self.bytes(rva)?.split(|b| *b == 0).next()
    }

    /// Every occurrence of the null-terminated string. Linkers merge a string into the tail of a
    /// longer one, so an occurrence in the middle of a string is valid as long as code points at it.
    fn strings(&self, value: &str) -> Vec<u64> {
        let pattern = [value.as_bytes(), &[0]].concat();
        let mut result = Vec::new();
        for s in self.sections.iter().filter(|s| !s.executable) {
            let data = &self.data[s.file_offset as usize..(s.file_offset + s.end - s.begin) as usize];
            let mut offset = 0;
            while let Ok(found) = find_pattern_simd(&data[offset..], &pattern, &[]) {
                offset += found as usize;
                result.push(s.begin + offset as u64);
                offset += 1;
            }
        }
        result
    }
}

/// Function ranges sorted by address. The unwind tables are exact but not complete: Windows leaves
/// out leaf functions and Valve builds its Linux code without them. The rest is filled with the
/// aligned `candidates`, exports and code pointers, each one lasting until the next function.
pub(crate) fn read_func_ranges(data: &[u8], mut candidates: Vec<u64>) -> Result<Vec<FuncRange>> {
    let file = object::File::parse(data)?;
    let image = Image::new(data)?;
    let mut ranges = Vec::new();

    if let Some(pdata) = file.section_by_name(".pdata") {
        let base = file.relative_address_base();
        for entry in pdata.data()?.chunks_exact(12) {
            let field = |i: usize| u32::from_le_bytes(entry[i..i + 4].try_into().unwrap()) as u64;
            let (begin, end, mut unwind) = (field(0), field(4), field(8));
            if begin == 0 {
                continue;
            }
            // Parts of a split function are chained to the part that holds the entry point.
            let mut start = begin;
            for _ in 0..32 {
                let Some(info) = image.u32(base + unwind) else { break };
                if (info >> 3) & 4 == 0 {
                    break;
                }
                let parent = base + unwind + 4 + ((((info >> 16) & 0xFF) as u64 + 1) & !1) * 2;
                let (Some(s), Some(u)) = (image.u32(parent), image.u32(parent + 8)) else { break };
                (start, unwind) = (s as u64, u as u64);
            }
            ranges.push(FuncRange { begin: base + begin, end: base + end, start: base + start });
        }
    } else if let Some(header) = file.section_by_name(".eh_frame_hdr") {
        let base = header.address();
        // Version 1, 4 byte .eh_frame pointer, udata4 count, table of sdata4 relative to the header.
        let table = match header.data()? {
            [1, _, 0x03, 0x3B, _, _, _, _, _, _, _, _, table @ ..] => table,
            _ => &[],
        };
        for entry in table.chunks_exact(8) {
            let field = |i: usize| i32::from_le_bytes(entry[i..i + 4].try_into().unwrap()) as i64;
            let begin = base.wrapping_add_signed(field(0));
            let fde = base.wrapping_add_signed(field(4));
            // The FDE holds the length after its pc-relative start address.
            if let (Some(pc), Some(len)) = (image.u32(fde + 8), image.u32(fde + 12))
                && (fde + 8).wrapping_add_signed(pc as i32 as i64) == begin
            {
                ranges.push(FuncRange { begin, end: begin + len as u64, start: begin });
            }
        }
    }

    ranges.sort_by_key(|r| r.begin);

    candidates.extend(file.exports()?.iter().map(|export| export.address()));
    if let Some(relocations) = file.dynamic_relocations() {
        candidates.extend(relocations.map(|(_, relocation)| relocation.addend() as u64));
    }
    candidates.retain(|c| c % 16 == 0 && image.is_code(*c) && func_start_in_ranges(&ranges, *c).is_none());
    candidates.sort();
    candidates.dedup();

    let known = ranges.len();
    for (i, &begin) in candidates.iter().enumerate() {
        let next = ranges[..known].partition_point(|r| r.begin < begin);
        let end = [
            candidates.get(i + 1).copied(),
            ranges[..known].get(next).map(|r| r.begin),
            image.section(begin).map(|s| s.end),
        ];
        let end = end.into_iter().flatten().min().unwrap_or(begin);
        ranges.push(FuncRange { begin, end, start: begin });
    }
    ranges.sort_by_key(|r| r.begin);
    Ok(ranges)
}

/// Start of the function that contains `rva`.
pub(crate) fn func_start_in_ranges(ranges: &[FuncRange], rva: u64) -> Option<u64> {
    let range = ranges[..ranges.partition_point(|r| r.begin <= rva)].last()?;
    (rva < range.end).then_some(range.start)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Place {
    Register(Register),
    /// Offset from rsp.
    Stack(u64),
}

struct Abi {
    arguments: &'static [Register],
    /// Offset from rsp of the first stack argument.
    stack_arguments: u64,
    /// Besides the argument registers.
    volatile: &'static [Register],
}

const WINDOWS: Abi = Abi {
    arguments: &[Register::RCX, Register::RDX, Register::R8, Register::R9],
    stack_arguments: 0x20,
    volatile: &[Register::RAX, Register::R10, Register::R11],
};
const LINUX: Abi = Abi {
    arguments: &[
        Register::RDI,
        Register::RSI,
        Register::RDX,
        Register::RCX,
        Register::R8,
        Register::R9,
    ],
    stack_arguments: 0,
    volatile: &[Register::RAX, Register::R10, Register::R11],
};

/// State right before a call.
struct Call<'c> {
    /// `None` for indirect calls.
    target: Option<u64>,
    /// Places holding a known address.
    known: &'c HashMap<Place, u64>,
    /// Addresses loaded since the previous call.
    loaded: &'c [u64],
    abi: &'static Abi,
}

impl Call<'_> {
    fn first_argument(&self) -> Option<u64> {
        self.known.get(&Place::Register(self.abi.arguments[0])).copied()
    }

    fn has_argument(&self, address: u64) -> bool {
        self.known.iter().any(|(place, value)| {
            *value == address
                && match place {
                    Place::Register(r) => self.abi.arguments.contains(r),
                    Place::Stack(offset) => *offset >= self.abi.stack_arguments,
                }
        })
    }
}

struct Searcher<'l> {
    library: &'l S2BinLib<'l>,
    binary: &'l str,
    image: Image<'l>,
    abi: &'static Abi,
}

impl Searcher<'_> {
    fn xrefs(&self, target: u64) -> &[u64] {
        self.library.find_xrefs_cached(self.binary, target).map_or(&[], |v| v)
    }

    fn func_start(&self, rva: u64) -> Option<u64> {
        self.library.find_func_start_rva(self.binary, rva).ok()
    }

    /// Tracks addresses from `rva` on and reports every call until `visit` returns false.
    /// Reads straight up to `end`, or without it follows the jumps until the code path ends.
    fn walk(&self, rva: u64, end: Option<u64>, mut visit: impl FnMut(&Call) -> bool) {
        const MAX_PATH: usize = 512;

        let Some(code) = self.image.bytes(rva) else { return };
        let mut decoder = Decoder::with_ip(64, code, rva, DecoderOptions::NONE);
        let mut info = InstructionInfoFactory::new();
        let mut instruction = Instruction::default();
        let mut known: HashMap<Place, u64> = HashMap::new();
        let mut loaded = Vec::new();
        let mut steps = 0;

        while decoder.can_decode() && end.map_or(steps < MAX_PATH, |end| decoder.ip() < end) {
            steps += 1;
            decoder.decode_out(&mut instruction);

            let branch = matches!(
                instruction.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
            .then(|| instruction.near_branch_target());

            let is_jump = matches!(
                instruction.flow_control(),
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
            );
            if is_jump && let Some(target) = branch
                && self.func_start(target) == self.func_start(instruction.ip())
            {
                if end.is_none() {
                    // Going back is a loop, everything there was already seen or is unrelated.
                    if target <= instruction.ip()
                        || decoder.set_position((target - rva) as usize).is_err()
                    {
                        return;
                    }
                    decoder.set_ip(target);
                }
                continue;
            }

            // A jump out of the function is a tail call.
            if is_jump || instruction.is_call_near() || instruction.is_call_near_indirect() {
                let call = Call { target: branch, known: &known, loaded: &loaded, abi: self.abi };
                if !visit(&call) || (is_jump && end.is_none()) {
                    return;
                }
                known.retain(|place, _| match place {
                    Place::Register(r) => {
                        !self.abi.arguments.contains(r) && !self.abi.volatile.contains(r)
                    }
                    Place::Stack(_) => false,
                });
                loaded.clear();
                continue;
            }
            if instruction.flow_control() == FlowControl::Return
                || instruction.flow_control() == FlowControl::Interrupt
                || instruction.is_invalid()
            {
                if end.is_none() {
                    return;
                }
                continue;
            }

            let stack = (instruction.memory_base() == Register::RSP
                && instruction.memory_index() == Register::None)
                .then(|| Place::Stack(instruction.memory_displacement64()));
            let (destination, value) = match instruction.code() {
                Code::Lea_r64_m if instruction.is_ip_rel_memory_operand() => {
                    loaded.push(instruction.ip_rel_memory_address());
                    (
                        Some(Place::Register(instruction.op0_register())),
                        Some(instruction.ip_rel_memory_address()),
                    )
                }
                Code::Mov_r64_rm64 | Code::Mov_rm64_r64 => {
                    let place = |i| match instruction.op_kind(i) {
                        OpKind::Register => Some(Place::Register(instruction.op_register(i))),
                        _ => stack,
                    };
                    (place(0), place(1).and_then(|p| known.get(&p).copied()))
                }
                _ => (None, None),
            };

            let written = |access| {
                matches!(
                    access,
                    OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
                )
            };
            let used = info.info(&instruction);
            for register in used.used_registers().iter().filter(|r| written(r.access())) {
                let register = register.register().full_register();
                known.remove(&Place::Register(register));
                if register == Register::RSP {
                    known.retain(|place, _| matches!(place, Place::Register(_)));
                }
            }
            for memory in used.used_memory().iter().filter(|m| written(m.access())) {
                if memory.base() == Register::RSP {
                    let (begin, size) = (memory.displacement(), memory.memory_size().size() as u64);
                    known.retain(|place, _| match place {
                        Place::Stack(o) => *o >= begin.wrapping_add(size) || o.wrapping_add(8) <= begin,
                        Place::Register(_) => true,
                    });
                }
            }
            if let (Some(place), Some(value)) = (destination, value) {
                known.insert(place, value);
            }
        }
    }

    /// Visits the calls of every function that uses the convar or concommand name, the flag is
    /// set for the calls that receive the name.
    fn walk_registration(&self, name: &str, mut visit: impl FnMut(u64, &Call, bool)) {
        for string in self.image.strings(name) {
            let functions: BTreeSet<u64> =
                self.xrefs(string).iter().filter_map(|x| self.func_start(*x)).collect();
            for function in functions {
                let end = self.library.func_end_rva(self.binary, function);
                self.walk(function, end, |call| {
                    visit(function, call, call.known.values().any(|v| *v == string));
                    true
                });
            }
        }
    }

    /// Addresses that code has to use to reference it.
    fn targets(&self, reference: &FuncRef) -> Vec<u64> {
        let mut result = Vec::new();
        match reference.kind {
            RefKind::String => result = self.image.strings(reference.value),
            RefKind::VTable => {
                let vtable = match reference.value.split_once("::") {
                    Some((outer, inner)) => self.library.find_vtable_nested_2_rva(self.binary, outer, inner),
                    None => self.library.find_vtable_rva(self.binary, reference.value),
                };
                // Itanium code may load the start of the vtable and add the two header slots itself.
                if self.library.os != "windows" {
                    result.extend(vtable.as_ref().ok().map(|v| v - 16));
                }
                result.extend(vtable);
            }
            RefKind::VFunc => {
                let (class, base) = match reference.value.split_once('@') {
                    Some((class, base)) => (class, Some(base)),
                    None => (reference.value, None),
                };
                for vtable in self.library.get_vtables(self.binary).into_iter().flatten() {
                    let offset = match vtable.model {
                        VTableModel::Msvc { offset, .. } => offset as i64,
                        VTableModel::Itanium { offset_to_top } => -offset_to_top,
                    };
                    let is_base = |b: &BaseClassInfo| {
                        let base_offset = match b.details {
                            BaseClassModel::Msvc { displacement, .. } => displacement.mdisp as i64,
                            BaseClassModel::Itanium { offset, .. } => offset,
                        };
                        Some(b.type_name.as_str()) == base && base_offset == offset
                    };
                    if vtable.type_name == class && (base.is_none() || vtable.bases.iter().any(is_base)) {
                        result.extend(&vtable.methods);
                    }
                }
            }
            RefKind::ConVar => self.walk_registration(reference.value, |_, call, has_name| {
                // register(object, name, ...). Lookups by name have no global object there.
                if has_name && let Some(object) = call.first_argument()
                    && self.image.string(object) != Some(reference.value.as_bytes())
                    && !self.image.is_code(object)
                {
                    // The object starts with its index, followed by the pointer to its data.
                    result.extend([object, object + 8]);
                }
            }),
            RefKind::ConCommand => self.walk_registration(reference.value, |_, call, has_name| {
                if has_name {
                    result.extend(call.loaded.iter().filter(|a| self.image.is_code(**a)));
                }
            }),
        }
        result
    }

    fn functions_with_ref(&self, reference: &FuncRef) -> BTreeSet<u64> {
        let targets = self.targets(reference);
        if matches!(reference.kind, RefKind::ConCommand | RefKind::VFunc) {
            return targets.into_iter().collect();
        }

        let mut result: BTreeSet<u64> = targets
            .iter()
            .flat_map(|t| self.xrefs(*t))
            .filter_map(|x| self.func_start(*x))
            .collect();
        if reference.kind == RefKind::ConVar {
            // The initializer and the destructor it hands to atexit are not users of the convar.
            self.walk_registration(reference.value, |function, call, _| {
                result.remove(&function);
                if let Some(destructor) = call.first_argument() {
                    result.remove(&destructor);
                }
            });
        }
        result
    }

    fn functions_with_argument(
        &self,
        reference: &FuncRef,
        callers: Option<&BTreeSet<u64>>,
    ) -> BTreeSet<u64> {
        let mut result = BTreeSet::new();
        for target in self.targets(reference) {
            for xref in self.xrefs(target) {
                let caller = self.func_start(*xref);
                if callers.is_some_and(|c| !caller.is_some_and(|f| c.contains(&f))) {
                    continue;
                }
                self.walk(*xref, None, |call| {
                    if call.has_argument(target) {
                        result.extend(call.target);
                        return false;
                    }
                    call.known.values().any(|v| *v == target)
                });
            }
        }
        result
    }

    /// What the first of the searches that matches anything found.
    fn find_first(&self, searches: &[FuncSearch]) -> Result<Option<BTreeSet<u64>>> {
        let mut result = None;
        for search in searches {
            let found = self.find(search)?;
            let matched = !found.is_empty();
            result = Some(found);
            if matched {
                break;
            }
        }
        Ok(result)
    }

    fn called_functions(
        &self,
        bases: &BTreeSet<u64>,
        after: &[FuncRef],
        wanted: Option<&BTreeSet<u64>>,
    ) -> BTreeSet<u64> {
        let has_after = !after.is_empty();
        let after: Vec<u64> = after.iter().flat_map(|r| self.targets(r)).collect();
        let mut result = BTreeSet::new();
        for &base in bases {
            let end = self.library.func_end_rva(self.binary, base);
            let start = if !has_after {
                Some(base)
            } else {
                (after.iter().flat_map(|t| self.xrefs(*t)))
                    .filter(|x| self.func_start(**x) == Some(base))
                    .min()
                    .copied()
            };
            let Some(start) = start else { continue };

            self.walk(start, end, |call| {
                let callee = call.target.filter(|t| {
                    self.image.is_code(*t)
                        && !self.image.is_import(*t)
                        && wanted.is_none_or(|w| w.contains(t))
                });
                result.extend(callee);
                callee.is_none()
            });
        }
        result
    }

    fn find(&self, search: &FuncSearch) -> Result<BTreeSet<u64>> {
        if search.refs.is_empty() && search.arguments.is_empty() && search.call_bases.is_empty() {
            bail!("Search has no conditions.");
        }

        let callers = self.find_first(&search.callers)?;
        let sets = (search.refs.iter().map(|r| self.functions_with_ref(r)))
            .chain(search.arguments.iter().map(|a| self.functions_with_argument(a, callers.as_ref())));
        let found = sets.reduce(|a, b| &a & &b);

        Ok(match self.find_first(&search.call_bases)? {
            Some(bases) => self.called_functions(&bases, &search.after, found.as_ref()),
            None => found.unwrap_or_default(),
        })
    }
}

impl<'a> S2BinLib<'a> {
    /// End of the function that begins at `start_rva`, without its detached parts.
    fn func_end_rva(&self, binary_name: &str, start_rva: u64) -> Option<u64> {
        let ranges = self.func_ranges_cache.get(binary_name)?;
        let first = ranges.partition_point(|r| r.begin < start_rva);
        (ranges[first..].iter().take_while(|r| r.start == start_rva)).last().map(|r| r.end)
    }

    /// Returns the functions of the first search that matches exactly one. When none does, returns
    /// what the first search with several matches found, or nothing.
    /// Caches the cross-references of the binary on the first use.
    pub fn find_funcs_by_search_rva(
        &mut self,
        binary_name: &str,
        searches: &[FuncSearch],
    ) -> Result<Vec<u64>> {
        if !self.xrefs_cache.contains_key(binary_name) {
            self.dump_xrefs(binary_name)?;
        }
        if !self.vtables.contains_key(binary_name) && searches.iter().any(FuncSearch::uses_vfunc) {
            self.dump_vtables(binary_name)?;
        }

        let searcher = Searcher {
            library: self,
            binary: binary_name,
            image: Image::new(self.get_binary(binary_name)?)?,
            abi: if self.os == "windows" { &WINDOWS } else { &LINUX },
        };

        let mut ambiguous = Vec::new();
        for search in searches {
            let found = searcher.find(search)?;
            if found.len() == 1 {
                return Ok(found.into_iter().collect());
            }
            if ambiguous.is_empty() {
                ambiguous = found.into_iter().collect();
            }
        }
        Ok(ambiguous)
    }
}
