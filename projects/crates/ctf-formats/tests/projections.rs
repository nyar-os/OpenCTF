//! Format projection tests.
//!
//! Every fixture is built in memory and written to a unique file under the
//! system temporary directory, then removed when the guard drops. These are
//! format-fact assertions: the owner of each projection keeps them, the product
//! workflow does not re-assert them.

use open_ctf_domain::{BinaryView, CtfError};
use open_ctf_formats::*;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempFile(PathBuf);

impl TempFile {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let name = format!("open-ctf-{}-{id}-{label}.bin", std::process::id());
        Self(std::env::temp_dir().join(name))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, bytes: &[u8]) {
        fs::write(&self.0, bytes).expect("write fixture");
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        fs::remove_file(&self.0).ok();
    }
}

/// Decodes a hex literal into bytes.
///
/// The compressed fixtures below are fixed external vectors (Node.js 24.18.0
/// `zlib`), never bytes produced by the decoder under test, so a matching bug in
/// an encoder cannot hide a decode regression.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "hex literal has an odd length");
    (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex digit")).collect()
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn put_section(
    bytes: &mut [u8],
    offset: usize,
    name: &[u8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
    characteristics: u32,
) {
    let name_length = name.len().min(8);
    bytes[offset..offset + name_length].copy_from_slice(&name[..name_length]);
    put_u32(bytes, offset + 8, virtual_size);
    put_u32(bytes, offset + 12, virtual_address);
    put_u32(bytes, offset + 16, raw_size);
    put_u32(bytes, offset + 20, raw_pointer);
    put_u32(bytes, offset + 36, characteristics);
}

/// A two-section PE32+ image with a header at 0x80 and sections at 0x200/0x400.
fn pe_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x600];
    bytes[0] = 0x4d;
    bytes[1] = 0x5a;
    put_u32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put_u16(&mut bytes, 0x84, 0x8664);
    put_u16(&mut bytes, 0x86, 2);
    put_u16(&mut bytes, 0x94, 0xf0);
    put_u16(&mut bytes, 0x98, 0x20b);
    put_u32(&mut bytes, 0x98 + 16, 0x1000);
    put_u64(&mut bytes, 0x98 + 24, 0x1_4000_0000);
    put_u32(&mut bytes, 0x98 + 60, 0x200);
    put_section(&mut bytes, 0x188, b".text", 0x100, 0x1000, 0x200, 0x200, 0x6000_0020);
    put_section(&mut bytes, 0x1b0, b".data", 0x100, 0x2000, 0x200, 0x400, 0xc000_0040);
    bytes
}

/// A one-section PE64 whose `.text` payload is exactly `code`.
fn pe_code_bytes(code: &[u8]) -> Vec<u8> {
    let mut bytes = pe_bytes();
    put_u16(&mut bytes, 0x86, 1);
    put_u32(&mut bytes, 0x188 + 8, 0x10);
    put_u32(&mut bytes, 0x188 + 16, code.len() as u32);
    bytes.truncate(0x200);
    bytes.extend_from_slice(code);
    bytes
}

/// `pe_bytes()` plus one `CodeView` debug directory entry at RVA 0x2000.
fn pe_debug_bytes() -> Vec<u8> {
    let mut bytes = pe_bytes();
    put_u32(&mut bytes, 0x98 + 112 + 6 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 6 * 8 + 4, 28);

    let entry = 0x400;
    put_u32(&mut bytes, entry + 4, 0x1122_3344);
    put_u16(&mut bytes, entry + 8, 1);
    put_u16(&mut bytes, entry + 10, 2);
    put_u32(&mut bytes, entry + 12, 2);
    put_u32(&mut bytes, entry + 16, 44);
    put_u32(&mut bytes, entry + 20, 0x2040);
    put_u32(&mut bytes, entry + 24, 0x440);

    let record = 0x440;
    bytes[record..record + 4].copy_from_slice(b"RSDS");
    bytes[record + 4..record + 8].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    bytes[record + 8..record + 10].copy_from_slice(&0x5566u16.to_le_bytes());
    bytes[record + 10..record + 12].copy_from_slice(&0x7788u16.to_le_bytes());
    bytes[record + 12..record + 20].copy_from_slice(&[0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00]);
    put_u32(&mut bytes, record + 20, 7);
    bytes[record + 24..record + 44].copy_from_slice(b"C:\\build\\sample.pdb\0");
    bytes
}

/// A three-section ELF64 little-endian image with a name table at 0x300.
fn elf64_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x400];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 2);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, 0x401000);
    put_u64(&mut bytes, 40, 0x100);
    put_u16(&mut bytes, 58, 64);
    put_u16(&mut bytes, 60, 3);
    put_u16(&mut bytes, 62, 2);

    let names = b"\0.text\0.shstrtab\0";
    bytes[0x300..0x300 + names.len()].copy_from_slice(names);

    put_u32(&mut bytes, 0x140, 1);
    put_u32(&mut bytes, 0x144, 1);
    put_u64(&mut bytes, 0x148, 6);
    put_u64(&mut bytes, 0x150, 0x401000);
    put_u64(&mut bytes, 0x158, 0x200);
    put_u64(&mut bytes, 0x160, 0x10);

    put_u32(&mut bytes, 0x180, 7);
    put_u32(&mut bytes, 0x184, 3);
    put_u64(&mut bytes, 0x198, 0x300);
    put_u64(&mut bytes, 0x1a0, names.len() as u64);
    bytes
}

/// A two-section ELF32 little-endian image with a name table at 0x100.
fn elf32_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x300];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 2);
    put_u16(&mut bytes, 18, 3);
    put_u32(&mut bytes, 20, 1);
    put_u32(&mut bytes, 24, 0x8048000);
    put_u32(&mut bytes, 32, 0x80);
    put_u16(&mut bytes, 46, 40);
    put_u16(&mut bytes, 48, 3);
    put_u16(&mut bytes, 50, 2);

    let names = b"\0.text\0.shstrtab\0";
    bytes[0x100..0x100 + names.len()].copy_from_slice(names);

    put_u32(&mut bytes, 0xa8, 1);
    put_u32(&mut bytes, 0xac, 1);
    put_u32(&mut bytes, 0xb0, 6);
    put_u32(&mut bytes, 0xb4, 0x8048000);
    put_u32(&mut bytes, 0xb8, 0x200);
    put_u32(&mut bytes, 0xbc, 0x10);

    put_u32(&mut bytes, 0xd0, 7);
    put_u32(&mut bytes, 0xd4, 3);
    put_u32(&mut bytes, 0xe0, 0x100);
    put_u32(&mut bytes, 0xe4, names.len() as u32);
    bytes
}

#[test]
fn pe_header_sections_and_rva_mapping() {
    let file = TempFile::new("pe");
    file.write(&pe_bytes());
    let view = BinaryView::open(file.path()).expect("open PE");

    assert_eq!(view.format(), open_ctf_formats::BinaryFormat::Pe);
    assert_eq!(view.architecture(), open_ctf_formats::Architecture::X64);
    assert_eq!(view.size(), 0x600);

    let info = view.info().expect("PE info");
    assert_eq!(info.format, "pe");
    assert_eq!(info.architecture, "x64");
    assert_eq!(info.magic.as_deref(), Some("PE32+"));
    assert_eq!(info.entry_rva, Some(0x1000));
    assert_eq!(info.image_base, Some(0x1_4000_0000));
    assert_eq!(info.entry, Some(0x1_4000_1000));
    assert_eq!(info.section_count, 2);
    assert_eq!(info.hash.len(), 16);

    let sections = view.sections().expect("PE sections");
    assert_eq!(sections.len(), 2);
    assert_eq!(sections[0].name, ".text");
    assert_eq!(sections[0].virtual_address, 0x1000);
    assert_eq!(sections[0].raw_pointer, 0x200);
    assert!(sections[0].readable && sections[0].executable && !sections[0].writable);
    assert_eq!(sections[1].name, ".data");
    assert!(sections[1].readable && sections[1].writable && !sections[1].executable);

    assert_eq!(view.rva_to_offset(0x10).unwrap(), 0x10);
    assert_eq!(view.rva_to_offset(0x1000).unwrap(), 0x200);
    assert_eq!(view.rva_to_offset(0x2010).unwrap(), 0x410);
    let error = view.rva_to_offset(0x9000).unwrap_err();
    assert_eq!(error.code(), "binary/range");
}

#[test]
fn elf64_header_names_and_rva_mapping() {
    let file = TempFile::new("elf64");
    file.write(&elf64_bytes());
    let view = BinaryView::open(file.path()).expect("open ELF64");

    assert_eq!(view.format(), open_ctf_formats::BinaryFormat::Elf);
    assert_eq!(view.architecture(), open_ctf_formats::Architecture::X64);

    let info = view.info().expect("ELF info");
    assert_eq!(info.magic.as_deref(), Some("ELF64"));
    assert_eq!(info.entry, Some(0x401000));
    assert_eq!(info.section_count, 3);

    let sections = view.sections().expect("ELF sections");
    assert_eq!(sections[1].name, ".text");
    assert_eq!(sections[1].virtual_address, 0x401000);
    assert_eq!(sections[1].raw_pointer, 0x200);
    assert!(sections[1].executable);
    assert_eq!(sections[2].name, ".shstrtab");

    assert_eq!(view.rva_to_offset(0x401004).unwrap(), 0x204);
    assert_eq!(view.rva_to_offset(0x1234).unwrap_err().code(), "binary/range");
}

#[test]
fn elf32_header_detection() {
    let file = TempFile::new("elf32");
    file.write(&elf32_bytes());
    let view = BinaryView::open(file.path()).expect("open ELF32");

    assert_eq!(view.architecture(), open_ctf_formats::Architecture::X86);
    let sections = view.sections().expect("ELF32 sections");
    assert_eq!(sections.len(), 3);
    assert_eq!(sections[1].name, ".text");
    assert_eq!(view.rva_to_offset(0x8048008).unwrap(), 0x208);
}

#[test]
fn malformed_big_endian_elf_is_rejected() {
    let mut bytes = elf64_bytes();
    bytes[5] = 2;
    let view = BinaryView::from_bytes("big-endian.elf", bytes);
    let error = view.info().unwrap_err();
    assert_eq!(error.code(), "binary/parse");
}

#[test]
fn macho_header_basics_only() {
    let mut bytes = vec![0u8; 32];
    bytes[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put_u32(&mut bytes, 4, 0x0100_000c);
    put_u32(&mut bytes, 12, 2);
    put_u32(&mut bytes, 16, 3);
    let view = BinaryView::from_bytes("sample.macho", bytes);

    assert_eq!(view.format(), open_ctf_formats::BinaryFormat::MachO);
    assert_eq!(view.architecture(), open_ctf_formats::Architecture::Arm64);
    let info = view.info().expect("Mach-O info");
    assert_eq!(info.magic.as_deref(), Some("Mach-O 64"));
    assert_eq!(info.cpu_type, Some(0x0100_000c));
    assert_eq!(info.file_type, Some(2));
    assert_eq!(info.command_count, Some(3));
    assert_eq!(view.sections().unwrap_err().code(), "binary/parse");
}

#[test]
fn unknown_file_reports_unknown_and_refuses_mapping() {
    let view = BinaryView::from_bytes("note.txt", b"just some text".to_vec());
    let info = view.info().expect("unknown info");
    assert_eq!(info.format, "unknown");
    assert_eq!(info.architecture, "unknown");
    assert_eq!(info.section_count, 0);
    assert!(info.magic.is_none());
    assert_eq!(view.sections().unwrap_err().code(), "binary/unsupported");
    assert_eq!(view.rva_to_offset(0).unwrap_err().code(), "binary/unsupported");
}

/// 单节 `PE32+`：`.rdata` 覆盖文件 0x200..0x800，内含导入、导出与一个 `COFF` 符号。
fn pe_analysis_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x800];
    bytes[0..2].copy_from_slice(b"MZ");
    put_u32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put_u16(&mut bytes, 0x84, 0x8664);
    put_u16(&mut bytes, 0x86, 1);
    put_u32(&mut bytes, 0x8c, 0x600);
    put_u32(&mut bytes, 0x90, 1);
    put_u16(&mut bytes, 0x94, 0xf0);
    put_u16(&mut bytes, 0x98, 0x20b);
    put_u64(&mut bytes, 0x98 + 24, 0x1_4000_0000);
    put_u32(&mut bytes, 0x98 + 56, 0x2000);
    put_u32(&mut bytes, 0x98 + 60, 0x200);
    put_u32(&mut bytes, 0x98 + 112, 0x1100);
    put_u32(&mut bytes, 0x98 + 116, 0x28);
    put_u32(&mut bytes, 0x98 + 120, 0x1000);
    put_u32(&mut bytes, 0x98 + 124, 0x28);

    let section = 0x188;
    bytes[section..section + 6].copy_from_slice(b".rdata");
    put_u32(&mut bytes, section + 8, 0x600);
    put_u32(&mut bytes, section + 12, 0x1000);
    put_u32(&mut bytes, section + 16, 0x600);
    put_u32(&mut bytes, section + 20, 0x200);
    put_u32(&mut bytes, section + 36, 0x4000_0040);

    put_u32(&mut bytes, 0x200, 0x1040);
    put_u32(&mut bytes, 0x20c, 0x1030);
    put_u32(&mut bytes, 0x210, 0x1060);
    bytes[0x230..0x23d].copy_from_slice(b"KERNEL32.dll\0");
    put_u64(&mut bytes, 0x240, 0x1080);
    put_u64(&mut bytes, 0x248, 0x8000_0000_0000_0001);
    put_u64(&mut bytes, 0x260, 0x1080);
    put_u64(&mut bytes, 0x268, 0x8000_0000_0000_0001);
    bytes[0x282..0x28e].copy_from_slice(b"ExitProcess\0");

    put_u32(&mut bytes, 0x300 + 12, 0x1130);
    put_u32(&mut bytes, 0x300 + 16, 1);
    put_u32(&mut bytes, 0x300 + 20, 2);
    put_u32(&mut bytes, 0x300 + 24, 1);
    put_u32(&mut bytes, 0x300 + 28, 0x1140);
    put_u32(&mut bytes, 0x300 + 32, 0x1148);
    put_u32(&mut bytes, 0x300 + 36, 0x114c);
    bytes[0x330..0x33b].copy_from_slice(b"sample.dll\0");
    put_u32(&mut bytes, 0x340, 0x1000);
    put_u32(&mut bytes, 0x348, 0x1150);
    put_u16(&mut bytes, 0x34c, 0);
    bytes[0x350..0x356].copy_from_slice(b"Start\0");

    bytes[0x600..0x606].copy_from_slice(b"native");
    put_u32(&mut bytes, 0x608, 0x1000);
    put_u16(&mut bytes, 0x60c, 1);
    put_u16(&mut bytes, 0x60e, 0x20);
    bytes[0x610] = 2;
    put_u32(&mut bytes, 0x612, 4);
    bytes
}

#[test]
fn pe_imports_exports_and_symbols_flow_through_the_engine() {
    let file = TempFile::new("pe-analysis");
    file.write(&pe_analysis_bytes());
    let view = BinaryView::open(file.path()).expect("open PE");

    let imports = view.imports(None).expect("imports");
    assert_eq!(imports.total, 2);
    assert_eq!(imports.entries[0].module, "KERNEL32.dll");
    assert_eq!(imports.entries[0].name.as_deref(), Some("ExitProcess"));
    assert_eq!(imports.entries[0].address, Some(0x1_4000_1060));
    assert_eq!(imports.entries[1].ordinal, Some(1));
    assert_eq!(imports.entries[1].address, Some(0x1_4000_1068));
    assert!(!imports.truncated);

    let limited = view.imports(Some(1)).expect("bounded imports");
    assert_eq!(limited.entries.len(), 1);
    assert_eq!(limited.total, 2);
    assert!(limited.truncated);

    let exports = view.exports(None).expect("exports");
    assert_eq!(exports.entries.len(), 1);
    assert_eq!(exports.entries[0].name.as_deref(), Some("Start"));
    assert_eq!(exports.entries[0].ordinal, Some(1));
    assert_eq!(exports.entries[0].address, Some(0x1_4000_1000));

    let symbols = view.symbols(None).expect("symbols");
    assert_eq!(symbols.entries.len(), 1);
    assert_eq!(symbols.entries[0].name, "native");
    assert_eq!(symbols.entries[0].kind, "function");
    assert_eq!(symbols.entries[0].binding, "global");
    assert_eq!(symbols.entries[0].section.as_deref(), Some(".rdata"));
    assert_eq!(symbols.entries[0].address, 0x1_4000_1000);
}

#[test]
fn pe_debug_directory_reports_codeview_records() {
    let file = TempFile::new("pe-debug");
    file.write(&pe_debug_bytes());
    let view = BinaryView::open(file.path()).expect("open PE");

    let report = view.debug(None).expect("debug");
    assert_eq!(report.total, 1);
    assert!(!report.truncated);
    let entry = &report.entries[0];
    assert_eq!(entry.debug_type, "codeview");
    assert_eq!(entry.timestamp, 0x1122_3344);
    assert_eq!(entry.major_version, 1);
    assert_eq!(entry.minor_version, 2);
    assert_eq!(entry.size_of_data, 44);
    assert_eq!(entry.address_of_raw_data, 0x2040);
    assert_eq!(entry.pointer_to_raw_data, 0x440);

    let code_view = entry.code_view.as_ref().expect("RSDS record");
    assert_eq!(code_view.signature, "RSDS");
    assert_eq!(code_view.guid.as_deref(), Some("11223344-5566-7788-99aa-bbccddeeff00"));
    assert_eq!(code_view.age, 7);
    assert_eq!(code_view.offset, None);
    assert_eq!(code_view.timestamp, None);
    assert_eq!(code_view.path, "C:\\build\\sample.pdb");

    let limited = view.debug(Some(0)).expect("bounded debug");
    assert_eq!(limited.entries.len(), 0);
    assert_eq!(limited.total, 1);
    assert!(limited.truncated);
}

#[test]
fn pe_without_a_debug_directory_reports_no_entries() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    let report = view.debug(None).expect("debug");
    assert_eq!(report.total, 0);
    assert!(report.entries.is_empty());
    assert!(!report.truncated);
}

#[test]
fn debug_directory_is_unsupported_outside_pe() {
    let view = BinaryView::from_bytes("note.txt", b"not a PE file".to_vec());
    assert_eq!(view.debug(None).unwrap_err().code(), "binary/unsupported");
}

#[test]
fn x64_disassembly_decodes_mov_sub_ret() {
    let bytes = pe_code_bytes(&[0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0xc3]);
    let view = BinaryView::from_bytes("code.exe", bytes);

    let report = view.disasm(&DisassembleOptions::new(0x200)).expect("x64 disasm");
    assert_eq!(report.architecture, "x64");
    assert_eq!(report.bitness, 64);
    assert_eq!(report.start_offset, 0x200);
    assert_eq!(report.start_address, 0x1_4000_1000);
    assert_eq!(report.syntax, "intel");
    assert!(!report.truncated);
    assert_eq!(report.instructions.len(), 3);

    assert_eq!(report.instructions[0].address, 0x1_4000_1000);
    assert_eq!(report.instructions[0].offset, 0x200);
    assert_eq!(report.instructions[0].length, 3);
    assert_eq!(report.instructions[0].bytes, "4889e5");
    assert_eq!(report.instructions[0].text, "mov rbp,rsp");
    assert_eq!(report.instructions[1].text, "sub rsp,0x20");
    assert_eq!(report.instructions[2].text, "ret");
    assert_eq!(report.instructions[2].offset, 0x207);
}

#[test]
fn x86_disassembly_uses_the_detected_bitness() {
    let mut bytes = elf32_bytes();
    bytes[0x200..0x204].copy_from_slice(&[0x55, 0x89, 0xe5, 0xc3]);
    put_u32(&mut bytes, 0xbc, 4);
    bytes.truncate(0x204);
    let view = BinaryView::from_bytes("code.elf", bytes);

    let report = view.disasm(&DisassembleOptions::new(0x200)).expect("x86 disasm");
    assert_eq!(report.architecture, "x86");
    assert_eq!(report.bitness, 32);
    assert_eq!(report.start_address, 0x200);
    assert_eq!(report.instructions.len(), 3);
    assert_eq!(report.instructions[0].text, "push ebp");
    assert_eq!(report.instructions[1].text, "mov ebp,esp");
    assert_eq!(report.instructions[2].text, "ret");
}

#[test]
fn disassembly_honours_the_count_and_syntax_options() {
    let bytes = pe_code_bytes(&[0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0xc3]);
    let view = BinaryView::from_bytes("code.exe", bytes);

    let mut options = DisassembleOptions::new(0x200);
    options.count = 2;
    options.syntax = DisassemblySyntax::Nasm;
    let report = view.disasm(&options).expect("bounded disasm");
    assert_eq!(report.syntax, "nasm");
    assert_eq!(report.instructions.len(), 2);
    assert!(report.truncated);
}

#[test]
fn disassembly_is_unsupported_outside_x86_and_x64() {
    let mut bytes = vec![0u8; 32];
    bytes[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put_u32(&mut bytes, 4, 0x0100_000c);
    put_u32(&mut bytes, 12, 2);
    put_u32(&mut bytes, 16, 3);
    let view = BinaryView::from_bytes("sample.macho", bytes);

    let error = view.disasm(&DisassembleOptions::new(0)).unwrap_err();
    assert_eq!(error.code(), "binary/unsupported");
}

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(|unit| unit.to_le_bytes()).collect()
}

fn version_block(key: &str, value_length: u16, value_type: u16, value: &[u8], children: &[u8]) -> Vec<u8> {
    let mut block = vec![0u8, 0];
    block.extend_from_slice(&value_length.to_le_bytes());
    block.extend_from_slice(&value_type.to_le_bytes());
    block.extend_from_slice(&utf16z(key));
    while block.len() % 4 != 0 {
        block.push(0);
    }
    block.extend_from_slice(value);
    while block.len() % 4 != 0 {
        block.push(0);
    }
    block.extend_from_slice(children);
    while block.len() % 4 != 0 {
        block.push(0);
    }
    let length = block.len() as u16;
    block[0..2].copy_from_slice(&length.to_le_bytes());
    block
}

/// A `VS_VERSIONINFO` payload with fixed info 1.2.3.4 / 5.6.7.8 and two strings.
fn version_payload() -> Vec<u8> {
    let mut fixed = vec![0u8; 52];
    put_u32(&mut fixed, 0, 0xFEEF_04BD);
    put_u32(&mut fixed, 4, 0x0001_0000);
    put_u32(&mut fixed, 8, 0x0001_0002);
    put_u32(&mut fixed, 12, 0x0003_0004);
    put_u32(&mut fixed, 16, 0x0005_0006);
    put_u32(&mut fixed, 20, 0x0007_0008);
    put_u32(&mut fixed, 24, 0x3f);
    put_u32(&mut fixed, 32, 0x4);
    put_u32(&mut fixed, 36, 0x1);

    let company = version_block("CompanyName", 8, 1, &utf16z("OpenCTF"), &[]);
    let description = version_block("FileDescription", 7, 1, &utf16z("Sample"), &[]);
    let mut table_children = company;
    table_children.extend_from_slice(&description);
    let table = version_block("040904B0", 0, 1, &[], &table_children);
    let string_file_info = version_block("StringFileInfo", 0, 1, &[], &table);
    version_block("VS_VERSION_INFO", 52, 0, &fixed, &string_file_info)
}

/// A PE32+ image whose `.rsrc` section carries one `RT_VERSION` resource.
fn pe_version_bytes() -> Vec<u8> {
    let payload = version_payload();
    let mut bytes = vec![0u8; 0x600];
    bytes[0..2].copy_from_slice(b"MZ");
    put_u32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put_u16(&mut bytes, 0x84, 0x8664);
    put_u16(&mut bytes, 0x86, 1);
    put_u16(&mut bytes, 0x94, 0xf0);
    put_u16(&mut bytes, 0x98, 0x20b);
    put_u32(&mut bytes, 0x98 + 16, 0x1000);
    put_u64(&mut bytes, 0x98 + 24, 0x1_4000_0000);
    put_u32(&mut bytes, 0x98 + 56, 0x2000);
    put_u32(&mut bytes, 0x98 + 60, 0x200);
    put_u32(&mut bytes, 0x98 + 112 + 2 * 8, 0x1000);
    put_u32(&mut bytes, 0x98 + 112 + 2 * 8 + 4, 0x400);
    put_section(&mut bytes, 0x188, b".rsrc", 0x400, 0x1000, 0x400, 0x200, 0x4000_0040);

    // Root -> type (16) -> name (1) -> language (0x0409) -> data entry.
    put_u16(&mut bytes, 0x200 + 12, 0);
    put_u16(&mut bytes, 0x200 + 14, 1);
    put_u32(&mut bytes, 0x210, 16);
    put_u32(&mut bytes, 0x210 + 4, 0x8000_0020);
    put_u16(&mut bytes, 0x220 + 12, 0);
    put_u16(&mut bytes, 0x220 + 14, 1);
    put_u32(&mut bytes, 0x230, 1);
    put_u32(&mut bytes, 0x230 + 4, 0x8000_0060);
    put_u16(&mut bytes, 0x260 + 12, 0);
    put_u16(&mut bytes, 0x260 + 14, 1);
    put_u32(&mut bytes, 0x270, 0x0409);
    put_u32(&mut bytes, 0x270 + 4, 0x80);
    put_u32(&mut bytes, 0x280, 0x1090);
    put_u32(&mut bytes, 0x280 + 4, payload.len() as u32);
    put_u32(&mut bytes, 0x280 + 8, 0x04b0);
    bytes[0x290..0x290 + payload.len()].copy_from_slice(&payload);
    bytes
}

#[test]
fn pe_version_resource_reports_fixed_info_and_strings() {
    let view = BinaryView::from_bytes("version.exe", pe_version_bytes());
    let report = view.version().expect("version report");

    assert!(report.present);
    let fixed = report.fixed.expect("fixed file info");
    assert_eq!(fixed.file_version, "1.2.3.4");
    assert_eq!(fixed.product_version, "5.6.7.8");
    assert_eq!(fixed.file_flags_mask, 0x3f);
    assert_eq!(fixed.file_os, 0x4);
    assert_eq!(fixed.file_type, 0x1);

    assert_eq!(report.total, 2);
    assert!(!report.truncated);
    let company = report.strings.iter().find(|entry| entry.key == "CompanyName").expect("CompanyName");
    assert_eq!(company.value, "OpenCTF");
    assert_eq!(company.language_id, 0x0409);
    assert_eq!(company.codepage, 0x04b0);
    let description = report.strings.iter().find(|entry| entry.key == "FileDescription").expect("FileDescription");
    assert_eq!(description.value, "Sample");
}

#[test]
fn pe_without_version_resource_reports_absence() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    let report = view.version().expect("version report");
    assert!(!report.present);
    assert!(report.fixed.is_none());
    assert!(report.strings.is_empty());
    assert!(report.note.is_none());
}

#[test]
fn version_resource_is_unsupported_outside_pe() {
    let view = BinaryView::from_bytes("note.txt", b"not a PE file".to_vec());
    assert_eq!(view.version().unwrap_err().code(), "binary/unsupported");
}

fn put_name16(bytes: &mut [u8], offset: usize, name: &[u8]) {
    let length = name.len().min(16);
    bytes[offset..offset + length].copy_from_slice(&name[..length]);
}

/// A thin arm64 Mach-O with `__TEXT,__text`, `LC_MAIN`, `LC_UUID`, one dylib
/// and `LC_BUILD_VERSION`. The code payload starts at file offset 0x200.
fn macho64_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x210];
    bytes[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put_u32(&mut bytes, 4, 0x0100_000c);
    put_u32(&mut bytes, 8, 0);
    put_u32(&mut bytes, 12, 2);
    put_u32(&mut bytes, 16, 5);
    put_u32(&mut bytes, 20, 280);
    put_u32(&mut bytes, 24, 0x0020_0085);

    let segment = 32;
    put_u32(&mut bytes, segment, 0x19);
    put_u32(&mut bytes, segment + 4, 152);
    put_name16(&mut bytes, segment + 8, b"__TEXT");
    put_u64(&mut bytes, segment + 24, 0x1000);
    put_u64(&mut bytes, segment + 32, 0x200);
    put_u64(&mut bytes, segment + 40, 0x200);
    put_u64(&mut bytes, segment + 48, 0x10);
    put_u32(&mut bytes, segment + 56, 5);
    put_u32(&mut bytes, segment + 60, 5);
    put_u32(&mut bytes, segment + 64, 1);

    let section = segment + 72;
    put_name16(&mut bytes, section, b"__text");
    put_name16(&mut bytes, section + 16, b"__TEXT");
    put_u64(&mut bytes, section + 32, 0x1000);
    put_u64(&mut bytes, section + 40, 0x10);
    put_u32(&mut bytes, section + 48, 0x200);
    put_u32(&mut bytes, section + 52, 2);
    put_u32(&mut bytes, section + 64, 0x8000_0400);

    let main = segment + 152;
    put_u32(&mut bytes, main, 0x8000_0028);
    put_u32(&mut bytes, main + 4, 24);
    put_u64(&mut bytes, main + 8, 0x200);

    let uuid = main + 24;
    put_u32(&mut bytes, uuid, 0x1b);
    put_u32(&mut bytes, uuid + 4, 24);
    bytes[uuid + 8..uuid + 24]
        .copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

    let dylib = uuid + 24;
    put_u32(&mut bytes, dylib, 0x0c);
    put_u32(&mut bytes, dylib + 4, 56);
    put_u32(&mut bytes, dylib + 8, 24);
    put_u32(&mut bytes, dylib + 12, 2);
    put_u32(&mut bytes, dylib + 16, 0x0001_0203);
    put_u32(&mut bytes, dylib + 20, 0x0001_0000);
    bytes[dylib + 24..dylib + 51].copy_from_slice(b"/usr/lib/libSystem.B.dylib\0");

    let build = dylib + 56;
    put_u32(&mut bytes, build, 0x32);
    put_u32(&mut bytes, build + 4, 24);
    put_u32(&mut bytes, build + 8, 1);
    put_u32(&mut bytes, build + 12, 0x000d_0100);
    put_u32(&mut bytes, build + 16, 0x000e_0000);

    bytes[0x200..0x210].copy_from_slice(&[0xc0, 0x03, 0x5f, 0xd6, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
    bytes
}

#[test]
fn macho_load_commands_report_identity_dylibs_and_entry() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    let report = view.macho().expect("Mach-O report");

    assert!(report.is_64);
    assert_eq!(report.endian, "little");
    assert_eq!(report.architecture, "arm64");
    assert_eq!(report.kind, "executable");
    assert_eq!(report.file_type, 2);
    assert_eq!(report.command_count, 5);
    assert_eq!(report.uuid.as_deref(), Some("00112233-4455-6677-8899-aabbccddeeff"));
    assert_eq!(report.platform.as_deref(), Some("macos"));
    assert_eq!(report.min_os.as_deref(), Some("13.1.0"));
    assert_eq!(report.sdk.as_deref(), Some("14.0.0"));
    assert_eq!(report.entry_offset, Some(0x200));
    assert_eq!(report.entry_address, Some(0x1000));

    assert_eq!(report.dylibs.len(), 1);
    assert_eq!(report.dylibs[0].kind, "load");
    assert_eq!(report.dylibs[0].name, "/usr/lib/libSystem.B.dylib");
    assert_eq!(report.dylibs[0].current_version, "1.2.3");
    assert_eq!(report.dylibs[0].compatibility_version, "1.0.0");

    assert_eq!(report.segments.len(), 1);
    assert_eq!(report.segments[0].name, "__TEXT");
    assert!(report.segments[0].readable && report.segments[0].executable && !report.segments[0].writable);

    assert_eq!(report.sections.len(), 1);
    assert_eq!(report.sections[0].segment, "__TEXT");
    assert_eq!(report.sections[0].name, "__text");
    assert_eq!(report.sections[0].address, 0x1000);
    assert_eq!(report.sections[0].file_offset, 0x200);
    assert!(report.sections[0].executable);
}

#[test]
fn macho_sections_and_entropy_come_from_the_section_table() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    let sections = view.sections().expect("Mach-O sections");
    assert_eq!(sections.len(), 1);
    assert_eq!(sections[0].name, "__TEXT,__text");
    assert_eq!(sections[0].raw_pointer, 0x200);

    let entropy = view.entropy().expect("Mach-O entropy");
    assert_eq!(entropy.sections.len(), 1);
    assert_eq!(entropy.sections[0].name, "__TEXT,__text");
    assert_eq!(entropy.sections[0].size, 0x10);
    assert_eq!(entropy.overlay, None);
}

#[test]
fn macho_report_is_unsupported_outside_macho() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    assert_eq!(view.macho().unwrap_err().code(), "binary/unsupported");
}

/// `macho64_bytes()` plus an `LC_SYMTAB` command, three `nlist_64` entries at
/// 0x300 and a string table at 0x340.
fn macho64_symbols_bytes() -> Vec<u8> {
    let mut bytes = macho64_bytes();
    bytes.resize(0x400, 0);
    put_u32(&mut bytes, 16, 6);
    put_u32(&mut bytes, 20, 304);

    let symtab = 32 + 280;
    put_u32(&mut bytes, symtab, 0x2);
    put_u32(&mut bytes, symtab + 4, 24);
    put_u32(&mut bytes, symtab + 8, 0x300);
    put_u32(&mut bytes, symtab + 12, 3);
    put_u32(&mut bytes, symtab + 16, 0x340);
    put_u32(&mut bytes, symtab + 20, 0x40);

    let strings = b"\0_main\0_printf\0Llabel\0";
    bytes[0x340..0x340 + strings.len()].copy_from_slice(strings);

    let main = 0x300;
    put_u32(&mut bytes, main, 1);
    bytes[main + 4] = 0x0f;
    bytes[main + 5] = 1;
    put_u16(&mut bytes, main + 6, 0);
    put_u64(&mut bytes, main + 8, 0x1000);

    let printf = main + 16;
    put_u32(&mut bytes, printf, 7);
    bytes[printf + 4] = 0x01;
    bytes[printf + 5] = 0;
    put_u16(&mut bytes, printf + 6, 0x0200);
    put_u64(&mut bytes, printf + 8, 0);

    let label = main + 32;
    put_u32(&mut bytes, label, 15);
    bytes[label + 4] = 0x0e;
    bytes[label + 5] = 1;
    put_u16(&mut bytes, label + 6, 0);
    put_u64(&mut bytes, label + 8, 0x1004);
    bytes
}

#[test]
fn macho_symbols_decode_the_symtab() {
    let view = BinaryView::from_bytes("symbols.macho", macho64_symbols_bytes());
    let report = view.macho_symbols(None).expect("Mach-O symbols");

    assert_eq!(report.total, 3);
    assert!(!report.truncated);
    assert_eq!(report.string_table_size, 0x40);
    assert_eq!(report.symbols.len(), 3);

    assert_eq!(report.symbols[0].name, "_main");
    assert_eq!(report.symbols[0].kind, "section");
    assert_eq!(report.symbols[0].address, 0x1000);
    assert_eq!(report.symbols[0].section, Some(1));
    assert!(report.symbols[0].external);
    assert!(!report.symbols[0].debug);

    assert_eq!(report.symbols[1].name, "_printf");
    assert_eq!(report.symbols[1].kind, "undefined");
    assert_eq!(report.symbols[1].section, None);
    assert_eq!(report.symbols[1].descriptor, 0x0200);

    assert_eq!(report.symbols[2].name, "Llabel");
    assert_eq!(report.symbols[2].kind, "section");
    assert!(!report.symbols[2].external);
}

#[test]
fn macho_symbols_honour_the_limit() {
    let view = BinaryView::from_bytes("symbols.macho", macho64_symbols_bytes());
    let report = view.macho_symbols(Some(2)).expect("bounded Mach-O symbols");

    assert_eq!(report.total, 3);
    assert!(report.truncated);
    assert_eq!(report.symbols.len(), 2);
    assert_eq!(report.symbols[1].name, "_printf");
}

#[test]
fn macho_symbols_require_a_symtab() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    assert_eq!(view.macho_symbols(None).unwrap_err().code(), "binary/unsupported");

    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    assert_eq!(view.macho_symbols(None).unwrap_err().code(), "binary/unsupported");
}

#[test]
fn macho_function_starts_decode_uleb128_deltas() {
    let view = BinaryView::from_bytes("starts.macho", macho64_function_starts_bytes());
    let report = view.macho_function_starts(None).expect("Mach-O function starts");

    assert_eq!(report.image_base, 0x1000);
    assert_eq!(report.total, 3);
    assert!(!report.truncated);
    assert_eq!(report.addresses, vec![0x1100, 0x1120, 0x1160]);

    let bounded = BinaryView::from_bytes("starts.macho", macho64_function_starts_bytes())
        .macho_function_starts(Some(2))
        .expect("bounded function starts");
    assert_eq!(bounded.total, 3);
    assert!(bounded.truncated);
    assert_eq!(bounded.addresses, vec![0x1100, 0x1120]);
}

#[test]
fn macho_function_starts_require_the_command() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    assert_eq!(view.macho_function_starts(None).unwrap_err().code(), "binary/unsupported");

    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    assert_eq!(view.macho_function_starts(None).unwrap_err().code(), "binary/unsupported");
}

/// `macho64_bytes()` plus `LC_FUNCTION_STARTS` at 0x300 holding the deltas
/// 0x100, 0x20, 0x40 and a terminal zero.
fn macho64_function_starts_bytes() -> Vec<u8> {
    let mut bytes = macho64_bytes();
    bytes.resize(0x320, 0);
    put_u32(&mut bytes, 16, 6);
    put_u32(&mut bytes, 20, 304);

    let command = 32 + 280;
    put_u32(&mut bytes, command, 0x26);
    put_u32(&mut bytes, command + 4, 16);
    put_u32(&mut bytes, command + 8, 0x300);
    put_u32(&mut bytes, command + 12, 8);

    bytes[0x300] = 0x80;
    bytes[0x301] = 0x02;
    bytes[0x302] = 0x20;
    bytes[0x303] = 0x40;
    bytes[0x304] = 0x00;
    bytes
}

#[test]
fn macho_exports_walk_the_dyld_trie() {
    let view = BinaryView::from_bytes("exports.macho", macho64_exports_bytes());
    let report = view.macho_exports().expect("Mach-O exports");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.total, 2);
    assert_eq!(report.exports.len(), 2);

    let first = &report.exports[0];
    assert_eq!(first.name, "_foo");
    assert_eq!(first.flags, 0);
    assert!(first.flag_names.is_empty());
    assert_eq!(first.address, Some(0x1000));
    assert_eq!(first.other, None);

    let second = &report.exports[1];
    assert_eq!(second.name, "_bar");
    assert_eq!(second.flags, 1);
    assert_eq!(second.flag_names, vec!["WEAK"]);
    assert_eq!(second.address, Some(0x1040));
}

#[test]
fn macho_exports_report_absence_and_reject_non_macho() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    assert!(!view.macho_exports().expect("empty export trie").present);

    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    assert_eq!(view.macho_exports().unwrap_err().code(), "binary/unsupported");
}

#[test]
fn macho_encryption_reports_the_crypt_range() {
    let view = BinaryView::from_bytes("encrypted.macho", macho64_encryption_bytes());
    let report = view.macho_encryption().expect("Mach-O encryption");

    assert!(report.present);
    assert!(report.is_64);
    assert_eq!(report.crypt_offset, 0x2000);
    assert_eq!(report.crypt_size, 0x1000);
    assert_eq!(report.crypt_id, 1);
    assert!(report.encrypted);
}

#[test]
fn macho_encryption_reports_absence_and_rejects_non_macho() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    let report = view.macho_encryption().expect("no encryption command");
    assert!(!report.present);
    assert!(!report.encrypted);

    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    assert_eq!(view.macho_encryption().unwrap_err().code(), "binary/unsupported");
}

/// `macho64_bytes()` plus `LC_ENCRYPTION_INFO_64` describing a 0x1000-byte
/// crypt range at file offset 0x2000 with cryptid 1.
fn macho64_encryption_bytes() -> Vec<u8> {
    let mut bytes = macho64_bytes();
    put_u32(&mut bytes, 16, 6);
    put_u32(&mut bytes, 20, 304);

    let command = 32 + 280;
    put_u32(&mut bytes, command, 0x2c);
    put_u32(&mut bytes, command + 4, 24);
    put_u32(&mut bytes, command + 8, 0x2000);
    put_u32(&mut bytes, command + 12, 0x1000);
    put_u32(&mut bytes, command + 16, 1);
    put_u32(&mut bytes, command + 20, 0);
    bytes
}

#[test]
fn macho_chained_fixups_report_imports_and_starts() {
    let view = BinaryView::from_bytes("chained.macho", macho64_chained_fixups_bytes());
    let report = view.macho_chained_fixups().expect("Mach-O chained fixups");

    assert!(report.present);
    assert_eq!(report.data_offset, 0x300);
    assert_eq!(report.data_size, 0x80);
    let header = report.header.expect("fixups header");
    assert_eq!(header.fixups_version, 0);
    assert_eq!(header.starts_offset, 0x30);
    assert_eq!(header.imports_offset, 0x1c);
    assert_eq!(header.symbols_offset, 0x24);
    assert_eq!(header.imports_count, 2);
    assert_eq!(header.imports_format, 1);
    assert_eq!(header.symbols_format, 0);

    assert_eq!(report.imports.len(), 2);
    assert_eq!(report.imports[0].lib_ordinal, 1);
    assert!(!report.imports[0].weak_import);
    assert_eq!(report.imports[0].name, "puts");
    assert_eq!(report.imports[0].addend, None);
    assert_eq!(report.imports[1].lib_ordinal, 2);
    assert!(report.imports[1].weak_import);
    assert_eq!(report.imports[1].name, "malloc");
    assert!(!report.truncated);

    assert_eq!(report.starts_in_image, Some(2));
    assert_eq!(report.starts_in_segment_count, 2);
}

#[test]
fn macho_chained_fixups_report_absence_and_reject_non_macho() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    let report = view.macho_chained_fixups().expect("no chained fixups command");
    assert!(!report.present);
    assert!(report.imports.is_empty());

    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    assert_eq!(view.macho_chained_fixups().unwrap_err().code(), "binary/unsupported");
}

/// `macho64_bytes()` plus `LC_DYLD_CHAINED_FIXUPS` pointing at `0x300`, with a
/// header (2 imports, uncompressed symbols), imports `puts` / `malloc` and a
/// two-segment starts table.
fn macho64_chained_fixups_bytes() -> Vec<u8> {
    let mut bytes = macho64_bytes();
    bytes.resize(0x400, 0);
    put_u32(&mut bytes, 16, 6);
    put_u32(&mut bytes, 20, 304);

    let command = 32 + 280;
    put_u32(&mut bytes, command, 0x8000_0034);
    put_u32(&mut bytes, command + 4, 16);
    put_u32(&mut bytes, command + 8, 0x300);
    put_u32(&mut bytes, command + 12, 0x80);

    put_u32(&mut bytes, 0x300, 0);
    put_u32(&mut bytes, 0x304, 0x30);
    put_u32(&mut bytes, 0x308, 0x1c);
    put_u32(&mut bytes, 0x30c, 0x24);
    put_u32(&mut bytes, 0x310, 2);
    put_u32(&mut bytes, 0x314, 1);
    put_u32(&mut bytes, 0x318, 0);

    put_u32(&mut bytes, 0x31c, 1);
    put_u32(&mut bytes, 0x320, 2 | (1 << 8) | (5 << 9));

    bytes[0x324..0x324 + 5].copy_from_slice(b"puts\0");
    bytes[0x329..0x329 + 7].copy_from_slice(b"malloc\0");

    put_u32(&mut bytes, 0x330, 2);
    put_u32(&mut bytes, 0x334, 0x0c);
    put_u32(&mut bytes, 0x338, 0x18);
    bytes
}

#[test]
fn macho_bindings_decode_classic_bind_opcodes() {
    let view = BinaryView::from_bytes("bindings.macho", macho64_bindings_bytes());
    let report = view.macho_bindings().expect("Mach-O dyld bind opcodes");

    assert!(report.present);
    assert_eq!(report.total, 6);
    assert!(!report.truncated);
    assert_eq!(report.bindings.len(), 6);

    let first = &report.bindings[0];
    assert_eq!(first.stream, "bind");
    assert_eq!(first.address, 0x1020);
    assert_eq!(first.segment, "__TEXT");
    assert_eq!(first.symbol, "___stack_chk_fail");
    assert_eq!(first.dylib, "/usr/lib/libSystem.B.dylib");
    assert_eq!(first.bind_type, "pointer");
    assert!(!first.weak);
    assert_eq!(first.addend, 0);

    let second = &report.bindings[1];
    assert_eq!(second.address, 0x1040);
    assert_eq!(second.symbol, "_bar");
    assert!(second.weak);
    assert_eq!(second.addend, 2);

    let third = &report.bindings[2];
    assert_eq!(third.stream, "weak");
    assert_eq!(third.address, 0x1000);
    assert_eq!(third.bind_type, "text-abs32");
    assert_eq!(third.dylib, "/usr/lib/libSystem.B.dylib");

    let fourth = &report.bindings[3];
    assert_eq!(fourth.stream, "lazy");
    assert_eq!(fourth.address, 0);
    assert_eq!(fourth.segment, "");
    assert_eq!(fourth.dylib, "/usr/lib/libz.1.dylib");

    assert_eq!(report.bindings[4].address, 8);
    assert_eq!(report.bindings[4].segment, "");

    let last = &report.bindings[5];
    assert_eq!(last.stream, "lazy");
    assert_eq!(last.address, 17);
    assert_eq!(last.symbol, "_lazy_a");
    assert_eq!(last.dylib, "/usr/lib/libz.1.dylib");
    assert_eq!(last.bind_type, "pointer");
    assert!(!last.weak);
}

#[test]
fn macho_bindings_report_absence_and_reject_non_macho() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    let report = view.macho_bindings().expect("no dyld info command");
    assert!(!report.present);
    assert!(report.bindings.is_empty());
    assert!(!report.truncated);

    let view = BinaryView::from_bytes("fat.macho", fat32_bytes());
    assert_eq!(view.macho_bindings().unwrap_err().code(), "binary/unsupported");

    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    assert_eq!(view.macho_bindings().unwrap_err().code(), "binary/unsupported");
}

/// `macho64_bytes()` plus a second `LC_LOAD_DYLIB` (`libz.1.dylib`), an
/// `LC_DYLD_INFO_ONLY` at 0x170 and bind, weak-bind and lazy-bind opcode
/// streams at 0x400, 0x480 and 0x4c0 with six bindings in total.
fn macho64_bindings_bytes() -> Vec<u8> {
    let mut bytes = macho64_bytes();
    bytes.resize(0x600, 0);
    put_u32(&mut bytes, 16, 7);
    put_u32(&mut bytes, 20, 384);

    let dylib = 32 + 280;
    put_u32(&mut bytes, dylib, 0x0c);
    put_u32(&mut bytes, dylib + 4, 56);
    put_u32(&mut bytes, dylib + 8, 24);
    put_u32(&mut bytes, dylib + 12, 2);
    put_u32(&mut bytes, dylib + 16, 0x0001_0203);
    put_u32(&mut bytes, dylib + 20, 0x0001_0000);
    bytes[dylib + 24..dylib + 46].copy_from_slice(b"/usr/lib/libz.1.dylib\0");

    let info = dylib + 56;
    put_u32(&mut bytes, info, 0x8000_0022);
    put_u32(&mut bytes, info + 4, 48);
    put_u32(&mut bytes, info + 8, 0);
    put_u32(&mut bytes, info + 12, 0);
    put_u32(&mut bytes, info + 16, 0x400);
    put_u32(&mut bytes, info + 20, 37);
    put_u32(&mut bytes, info + 24, 0x480);
    put_u32(&mut bytes, info + 28, 15);
    put_u32(&mut bytes, info + 32, 0x4c0);
    put_u32(&mut bytes, info + 36, 17);
    put_u32(&mut bytes, info + 40, 0);
    put_u32(&mut bytes, info + 44, 0);

    bytes[0x400] = 0x11;
    bytes[0x401] = 0x51;
    bytes[0x402] = 0x70;
    bytes[0x403] = 0x20;
    bytes[0x404] = 0x40;
    bytes[0x405..0x417].copy_from_slice(b"___stack_chk_fail\0");
    bytes[0x417] = 0x90;
    bytes[0x418] = 0x80;
    bytes[0x419] = 0x18;
    bytes[0x41a] = 0x62;
    bytes[0x41b] = 0x02;
    bytes[0x41c] = 0x41;
    bytes[0x41d..0x422].copy_from_slice(b"_bar\0");
    bytes[0x422] = 0xa0;
    bytes[0x423] = 0x08;
    bytes[0x424] = 0x00;

    bytes[0x480] = 0x11;
    bytes[0x481] = 0x52;
    bytes[0x482] = 0x70;
    bytes[0x483] = 0x00;
    bytes[0x484] = 0x42;
    bytes[0x485..0x48c].copy_from_slice(b"_wmain\0");
    bytes[0x48c] = 0x90;
    bytes[0x48d] = 0x00;

    bytes[0x4c0] = 0x20;
    bytes[0x4c1] = 0x02;
    bytes[0x4c2] = 0x51;
    bytes[0x4c3] = 0x40;
    bytes[0x4c4..0x4cc].copy_from_slice(b"_lazy_a\0");
    bytes[0x4cc] = 0xb0;
    bytes[0x4cd] = 0xc0;
    bytes[0x4ce] = 0x02;
    bytes[0x4cf] = 0x01;
    bytes[0x4d0] = 0x00;

    bytes
}

/// `macho64_bytes()` plus `LC_DYLD_EXPORTS_TRIE` at 0x300 exporting `_foo`
/// (address 0x1000) and the weak `_bar` (address 0x1040).
fn macho64_exports_bytes() -> Vec<u8> {
    let mut bytes = macho64_bytes();
    bytes.resize(0x320, 0);
    put_u32(&mut bytes, 16, 6);
    put_u32(&mut bytes, 20, 304);

    let command = 32 + 280;
    put_u32(&mut bytes, command, 0x8000_0033);
    put_u32(&mut bytes, command + 4, 16);
    put_u32(&mut bytes, command + 8, 0x300);
    put_u32(&mut bytes, command + 12, 24);

    let trie: [u8; 24] = [
        0x00, 0x02, b'_', b'f', b'o', b'o', 0x00, 0x0e, b'_', b'b', b'a', b'r', 0x00, 0x13, 0x03, 0x00, 0x80, 0x20, 0x00, 0x03,
        0x01, 0xc0, 0x20, 0x00,
    ];
    bytes[0x300..0x300 + trie.len()].copy_from_slice(&trie);
    bytes
}

fn put_be_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_be_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

/// A `fat_arch` container with an x86_64 and an arm64 slice.
fn fat32_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x2400];
    put_be_u32(&mut bytes, 0, 0xcafe_babe);
    put_be_u32(&mut bytes, 4, 2);

    put_be_u32(&mut bytes, 8, 0x0100_0007);
    put_be_u32(&mut bytes, 12, 3);
    put_be_u32(&mut bytes, 16, 0x1000);
    put_be_u32(&mut bytes, 20, 0x200);
    put_be_u32(&mut bytes, 24, 12);

    put_be_u32(&mut bytes, 28, 0x0100_000c);
    put_be_u32(&mut bytes, 32, 0);
    put_be_u32(&mut bytes, 36, 0x2000);
    put_be_u32(&mut bytes, 40, 0x300);
    put_be_u32(&mut bytes, 44, 14);

    bytes[0x1000..0x1004].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    bytes[0x2000..0x2004].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    bytes
}

#[test]
fn macho_fat_slices_report_architectures_and_ranges() {
    let view = BinaryView::from_bytes("universal.macho", fat32_bytes());
    let report = view.macho_slices().expect("fat slices");

    assert!(!report.is_fat64);
    assert_eq!(report.slices.len(), 2);

    assert_eq!(report.slices[0].index, 0);
    assert_eq!(report.slices[0].architecture, "x64");
    assert_eq!(report.slices[0].cpu_type, 0x0100_0007);
    assert_eq!(report.slices[0].offset, 0x1000);
    assert_eq!(report.slices[0].size, 0x200);
    assert_eq!(report.slices[0].alignment, 12);
    assert_eq!(report.slices[0].bits, Some(64));

    assert_eq!(report.slices[1].architecture, "arm64");
    assert_eq!(report.slices[1].offset, 0x2000);
    assert_eq!(report.slices[1].size, 0x300);

    let message = view.macho().unwrap_err().message().to_string();
    assert!(message.contains("macho-slices"), "unexpected message: {message}");
}

/// A `fat_arch_64` container with one arm64 slice and 64-bit ranges.
fn fat64_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x1200];
    put_be_u32(&mut bytes, 0, 0xcafe_babf);
    put_be_u32(&mut bytes, 4, 1);
    put_be_u32(&mut bytes, 8, 0x0100_000c);
    put_be_u32(&mut bytes, 12, 2);
    put_be_u64(&mut bytes, 16, 0x1000);
    put_be_u64(&mut bytes, 24, 0x100);
    put_be_u32(&mut bytes, 32, 12);
    put_be_u32(&mut bytes, 36, 0);
    bytes[0x1000..0x1004].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    bytes
}

#[test]
fn macho_fat64_slices_use_64_bit_ranges() {
    let view = BinaryView::from_bytes("universal.macho", fat64_bytes());
    let report = view.macho_slices().expect("fat64 slices");

    assert!(report.is_fat64);
    assert_eq!(report.slices.len(), 1);
    assert_eq!(report.slices[0].architecture, "arm64");
    assert_eq!(report.slices[0].offset, 0x1000);
    assert_eq!(report.slices[0].size, 0x100);
    assert_eq!(report.slices[0].bits, Some(64));
}

#[test]
fn macho_fat_slice_outside_the_file_is_a_parse_error() {
    let mut bytes = fat32_bytes();
    put_be_u32(&mut bytes, 20, 0x4000);
    let view = BinaryView::from_bytes("truncated.macho", bytes);
    assert_eq!(view.macho_slices().unwrap_err().code(), "binary/parse");
}

#[test]
fn macho_slices_require_a_fat_container() {
    let view = BinaryView::from_bytes("sample.macho", macho64_bytes());
    assert_eq!(view.macho_slices().unwrap_err().code(), "binary/unsupported");

    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    assert_eq!(view.macho_slices().unwrap_err().code(), "binary/unsupported");
}

#[test]
fn macho_slice_extraction_writes_only_the_selected_slice() {
    let source = TempFile::new("universal");
    source.write(&fat32_bytes());
    let view = BinaryView::open(source.path()).expect("open fat container");
    let output = std::env::temp_dir().join(format!("open-ctf-{}-extracted-slice.bin", std::process::id()));

    let report = view.extract_slice(1, &output).expect("extract slice");
    assert_eq!(report.index, 1);
    assert_eq!(report.architecture, "arm64");
    assert_eq!(report.offset, 0x2000);
    assert_eq!(report.size, 0x300);
    assert_eq!(report.output, output.display().to_string());

    let written = fs::read(&output).expect("read extracted slice");
    assert_eq!(written.len(), 0x300);
    assert_eq!(&written[..4], &[0xcf, 0xfa, 0xed, 0xfe]);
    assert_eq!(fs::read(source.path()).expect("read source").len(), 0x2400);
    fs::remove_file(&output).ok();

    assert_eq!(view.extract_slice(2, &output).unwrap_err().code(), "binary/range");
    assert_eq!(view.extract_slice(0, source.path()).unwrap_err().code(), "binary/io");

    let thin = BinaryView::from_bytes("thin.macho", macho64_bytes());
    assert_eq!(thin.extract_slice(0, &output).unwrap_err().code(), "binary/unsupported");
}

#[test]
fn pe_resources_walk_the_directory_tree() {
    let mut bytes = pe_bytes();
    put_u32(&mut bytes, 0x98 + 112 + 2 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 2 * 8 + 4, 0x100);

    let base = 0x400;
    put_u16(&mut bytes, base + 12, 1);
    put_u16(&mut bytes, base + 14, 1);
    put_u32(&mut bytes, base + 0x10, 0x8000_00c0);
    put_u32(&mut bytes, base + 0x14, 0x8000_0020);
    put_u32(&mut bytes, base + 0x18, 16);
    put_u32(&mut bytes, base + 0x1c, 0x8000_0070);

    put_u16(&mut bytes, base + 0x2c, 1);
    put_u32(&mut bytes, base + 0x30, 1);
    put_u32(&mut bytes, base + 0x34, 0x8000_0040);
    put_u16(&mut bytes, base + 0x4c, 1);
    put_u32(&mut bytes, base + 0x50, 0x409);
    put_u32(&mut bytes, base + 0x54, 0x60);
    put_u32(&mut bytes, base + 0x60, 0x1000);
    put_u32(&mut bytes, base + 0x64, 0x10);
    put_u32(&mut bytes, base + 0x68, 0);

    put_u16(&mut bytes, base + 0x7c, 1);
    put_u32(&mut bytes, base + 0x80, 1);
    put_u32(&mut bytes, base + 0x84, 0x8000_0090);
    put_u16(&mut bytes, base + 0x9c, 1);
    put_u32(&mut bytes, base + 0xa0, 0x409);
    put_u32(&mut bytes, base + 0xa4, 0xb0);
    put_u32(&mut bytes, base + 0xb0, 0x1000);
    put_u32(&mut bytes, base + 0xb4, 0x20);
    put_u32(&mut bytes, base + 0xb8, 1200);

    put_u16(&mut bytes, base + 0xc0, 4);
    for (index, unit) in "TEST".encode_utf16().enumerate() {
        put_u16(&mut bytes, base + 0xc2 + index * 2, unit);
    }

    let view = BinaryView::from_bytes("resources.exe", bytes);
    let report = view.resources().expect("PE resources");

    assert!(report.present);
    assert_eq!(report.total, 2);
    assert!(!report.truncated);
    assert_eq!(report.resources.len(), 2);

    assert_eq!(report.resources[0].resource_type, "TEST");
    assert_eq!(report.resources[0].name, "#1");
    assert_eq!(report.resources[0].language, 0x409);
    assert_eq!(report.resources[0].data_rva, 0x1000);
    assert_eq!(report.resources[0].size, 0x10);
    assert_eq!(report.resources[0].code_page, 0);

    assert_eq!(report.resources[1].resource_type, "VERSION");
    assert_eq!(report.resources[1].language, 0x409);
    assert_eq!(report.resources[1].size, 0x20);
    assert_eq!(report.resources[1].code_page, 1200);
}

#[test]
fn pe_resources_report_absence_and_reject_non_pe() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    let report = view.resources().expect("PE resources");
    assert!(!report.present);
    assert_eq!(report.total, 0);
    assert!(report.resources.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.resources().unwrap_err().code(), "binary/unsupported");
}

/// `pe_bytes()` plus two base relocation blocks behind data directory 5.
fn pe_relocations_bytes() -> Vec<u8> {
    let mut bytes = pe_bytes();
    put_u32(&mut bytes, 0x98 + 112 + 5 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 5 * 8 + 4, 24);

    let first = 0x400;
    put_u32(&mut bytes, first, 0x1000);
    put_u32(&mut bytes, first + 4, 16);
    put_u16(&mut bytes, first + 8, 0x3010);
    put_u16(&mut bytes, first + 10, 0x0000);
    put_u16(&mut bytes, first + 12, 0xa000);
    put_u16(&mut bytes, first + 14, 0x3018);

    let second = 0x410;
    put_u32(&mut bytes, second, 0x2000);
    put_u32(&mut bytes, second + 4, 8);
    bytes
}

#[test]
fn pe_relocations_decode_blocks_and_fixup_types() {
    let view = BinaryView::from_bytes("reloc.exe", pe_relocations_bytes());
    let report = view.relocations().expect("PE relocations");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.total_blocks, 2);
    assert_eq!(report.total_entries, 4);
    assert_eq!(report.blocks.len(), 2);

    assert_eq!(report.blocks[0].page_rva, 0x1000);
    assert_eq!(report.blocks[0].block_size, 16);
    assert_eq!(report.blocks[0].entries, 4);
    assert_eq!(report.blocks[0].kinds.len(), 3);
    assert_eq!(report.blocks[0].kinds[0].kind, "ABSOLUTE");
    assert_eq!(report.blocks[0].kinds[0].count, 1);
    assert_eq!(report.blocks[0].kinds[1].kind, "HIGHLOW");
    assert_eq!(report.blocks[0].kinds[1].count, 2);
    assert_eq!(report.blocks[0].kinds[2].kind, "DIR64");

    assert_eq!(report.blocks[1].page_rva, 0x2000);
    assert_eq!(report.blocks[1].entries, 0);
    assert!(report.blocks[1].kinds.is_empty());

    assert_eq!(report.kinds.len(), 3);
    assert_eq!(report.kinds[0].kind, "ABSOLUTE");
    assert_eq!(report.kinds[1].count, 2);
    assert_eq!(report.kinds[2].kind, "DIR64");
}

#[test]
fn pe_relocations_report_absence_and_reject_non_pe() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    let report = view.relocations().expect("PE relocations");
    assert!(!report.present);
    assert_eq!(report.total_blocks, 0);
    assert_eq!(report.total_entries, 0);
    assert!(report.blocks.is_empty());
    assert!(report.kinds.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.relocations().unwrap_err().code(), "binary/unsupported");
}

/// `pe_bytes()` plus two x64 runtime functions behind data directory 3.
fn pe_exception_bytes() -> Vec<u8> {
    let mut bytes = pe_bytes();
    put_u32(&mut bytes, 0x98 + 112 + 3 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 3 * 8 + 4, 24);

    put_u32(&mut bytes, 0x400, 0x1010);
    put_u32(&mut bytes, 0x404, 0x1040);
    put_u32(&mut bytes, 0x408, 0x2060);
    put_u32(&mut bytes, 0x40c, 0x1050);
    put_u32(&mut bytes, 0x410, 0x1080);
    put_u32(&mut bytes, 0x414, 0x2070);

    let handler = 0x460;
    bytes[handler] = 0x01 | (0x01 << 3);
    bytes[handler + 1] = 0x10;
    bytes[handler + 2] = 5;
    bytes[handler + 3] = (2 << 4) | 3;

    let chained = 0x470;
    bytes[chained] = 0x02 | (0x04 << 3);
    bytes
}

#[test]
fn pe_exception_decodes_x64_runtime_functions() {
    let view = BinaryView::from_bytes("guarded.exe", pe_exception_bytes());
    let report = view.exception().expect("PE exception directory");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.machine, 0x8664);
    assert_eq!(report.machine_name, "amd64");
    assert_eq!(report.entry_format, "x64");
    assert_eq!(report.entry_size, Some(12));
    assert_eq!(report.total, 2);
    assert_eq!(report.functions.len(), 2);

    let first = &report.functions[0];
    assert_eq!(first.begin_address, 0x1010);
    assert_eq!(first.end_address, 0x1040);
    assert_eq!(first.unwind_info, 0x2060);
    assert_eq!(first.unwind_offset, Some(0x460));
    let unwind = first.unwind.as_ref().expect("unwind header");
    assert_eq!(unwind.version, 1);
    assert_eq!(unwind.flags, 1);
    assert_eq!(unwind.flag_names, vec!["EHANDLER"]);
    assert_eq!(unwind.prolog_size, 0x10);
    assert_eq!(unwind.code_count, 5);
    assert_eq!(unwind.frame_register, 3);
    assert_eq!(unwind.frame_offset, 2);
    assert!(!unwind.chained);

    let second = &report.functions[1];
    assert_eq!(second.begin_address, 0x1050);
    assert_eq!(second.unwind_info, 0x2070);
    let unwind = second.unwind.as_ref().expect("chained unwind header");
    assert_eq!(unwind.version, 2);
    assert_eq!(unwind.flag_names, vec!["CHAININFO"]);
    assert!(unwind.chained);
}

#[test]
fn pe_exception_masks_arm64_packed_entries() {
    let mut bytes = pe_exception_bytes();
    put_u16(&mut bytes, 0x84, 0xaa64);
    put_u32(&mut bytes, 0x98 + 112 + 3 * 8 + 4, 8);
    put_u32(&mut bytes, 0x400, 0x1012);
    put_u32(&mut bytes, 0x404, 0x2060);

    let report = BinaryView::from_bytes("arm64.exe", bytes).exception().expect("ARM64 exception directory");
    assert!(report.present);
    assert_eq!(report.machine_name, "arm64");
    assert_eq!(report.entry_format, "arm64");
    assert_eq!(report.entry_size, Some(8));
    assert_eq!(report.total, 1);
    assert_eq!(report.functions.len(), 1);
    assert_eq!(report.functions[0].begin_address, 0x1010);
    assert_eq!(report.functions[0].end_address, 0);
    assert_eq!(report.functions[0].unwind_info, 0x2060);
    assert!(report.functions[0].unwind.is_none());
}

#[test]
fn pe_exception_reports_absence_and_rejects_non_pe() {
    let report = BinaryView::from_bytes("plain.exe", pe_bytes()).exception().expect("PE exception directory");
    assert!(!report.present);
    assert_eq!(report.total, 0);
    assert!(report.functions.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.exception().unwrap_err().code(), "binary/unsupported");
}

/// `pe_bytes()` plus two delay-load descriptors behind data directory 13.
fn pe_delay_bytes() -> Vec<u8> {
    let mut bytes = pe_bytes();
    put_u32(&mut bytes, 0x98 + 112 + 13 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 13 * 8 + 4, 96);

    put_u32(&mut bytes, 0x400 + 4, 0x20a0);
    put_u32(&mut bytes, 0x400 + 8, 0x2008);
    put_u32(&mut bytes, 0x400 + 12, 0x2070);
    put_u32(&mut bytes, 0x400 + 16, 0x2060);
    put_u32(&mut bytes, 0x400 + 28, 0x1122_3344);

    put_u32(&mut bytes, 0x420 + 4, 0x20b0);
    put_u32(&mut bytes, 0x420 + 8, 0x2010);
    put_u32(&mut bytes, 0x420 + 12, 0x2090);
    put_u32(&mut bytes, 0x420 + 16, 0x2080);
    // 0x440 stays the all-zero terminator.

    put_u32(&mut bytes, 0x460, 0x20c0);
    put_u32(&mut bytes, 0x464, 0x8000_0005);
    put_u32(&mut bytes, 0x470, 0x1000);
    put_u32(&mut bytes, 0x474, 0x2000);
    put_u32(&mut bytes, 0x480, 0x20d0);
    put_u32(&mut bytes, 0x490, 0x3000);

    bytes[0x4a0..0x4aa].copy_from_slice(b"FIRST.DLL\0");
    bytes[0x4b0..0x4bb].copy_from_slice(b"SECOND.DLL\0");
    put_u16(&mut bytes, 0x4c0, 7);
    bytes[0x4c2..0x4ca].copy_from_slice(b"FuncOne\0");
    bytes[0x4d2..0x4d6].copy_from_slice(b"One\0");
    bytes
}

#[test]
fn pe_delay_imports_walk_descriptors_and_thunks() {
    let view = BinaryView::from_bytes("delayed.exe", pe_delay_bytes());
    let report = view.delay_imports().expect("PE delay-import directory");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.directory_rva, 0x2000);
    assert_eq!(report.total_modules, 2);
    assert_eq!(report.modules.len(), 2);
    assert_eq!(report.total_thunks, 3);

    let first = &report.modules[0];
    assert_eq!(first.name, "FIRST.DLL");
    assert_eq!(first.timestamp, 0x1122_3344);
    assert_eq!(first.module_handle_rva, 0x2008);
    assert_eq!(first.iat_rva, 0x2070);
    assert_eq!(first.int_rva, 0x2060);
    assert_eq!(first.thunks.len(), 2);
    let by_name = &first.thunks[0];
    assert_eq!(by_name.int_rva, 0x2060);
    assert_eq!(by_name.iat_rva, Some(0x2070));
    assert_eq!(by_name.name.as_deref(), Some("FuncOne"));
    assert_eq!(by_name.hint, Some(7));
    assert_eq!(by_name.ordinal, None);
    let by_ordinal = &first.thunks[1];
    assert_eq!(by_ordinal.int_rva, 0x2064);
    assert_eq!(by_ordinal.iat_rva, Some(0x2074));
    assert_eq!(by_ordinal.name, None);
    assert_eq!(by_ordinal.ordinal, Some(5));

    let second = &report.modules[1];
    assert_eq!(second.name, "SECOND.DLL");
    assert_eq!(second.timestamp, 0);
    assert_eq!(second.thunks.len(), 1);
    assert_eq!(second.thunks[0].name.as_deref(), Some("One"));
    assert_eq!(second.thunks[0].hint, Some(0));
    assert_eq!(second.thunks[0].iat_rva, Some(0x2090));
}

#[test]
fn pe_delay_imports_flag_unreadable_int_tables() {
    let mut bytes = pe_delay_bytes();
    put_u32(&mut bytes, 0x400 + 16, 0x9000);

    let report = BinaryView::from_bytes("broken.exe", bytes).delay_imports().expect("PE delay-import directory");
    assert!(report.present);
    assert!(report.truncated);
    assert_eq!(report.modules.len(), 2);
    assert!(report.modules[0].thunks.is_empty());
    assert_eq!(report.modules[0].int_rva, 0x9000);
}

#[test]
fn pe_delay_imports_report_absence_and_reject_non_pe() {
    let report = BinaryView::from_bytes("plain.exe", pe_bytes()).delay_imports().expect("PE delay-import directory");
    assert!(!report.present);
    assert_eq!(report.total_modules, 0);
    assert!(report.modules.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.delay_imports().unwrap_err().code(), "binary/unsupported");
}

/// `pe_bytes()` plus two bound-import descriptors behind data directory 11.
fn pe_bound_bytes() -> Vec<u8> {
    let mut bytes = pe_bytes();
    put_u32(&mut bytes, 0x98 + 112 + 11 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 11 * 8 + 4, 48);

    put_u32(&mut bytes, 0x400, 0x1122_3344);
    put_u16(&mut bytes, 0x404, 0x40);
    put_u16(&mut bytes, 0x406, 2);
    put_u32(&mut bytes, 0x408, 0x5566_7788);
    put_u16(&mut bytes, 0x40c, 0x50);
    put_u32(&mut bytes, 0x410, 0);
    put_u16(&mut bytes, 0x414, 0x60);
    put_u32(&mut bytes, 0x418, 0x99aa_bbcc);
    put_u16(&mut bytes, 0x41c, 0x70);
    // 0x420 stays the all-zero terminator.

    bytes[0x440..0x44a].copy_from_slice(b"BOUND.DLL\0");
    bytes[0x450..0x459].copy_from_slice(b"REF1.DLL\0");
    bytes[0x460..0x469].copy_from_slice(b"REF2.DLL\0");
    bytes[0x470..0x47b].copy_from_slice(b"SECOND.DLL\0");
    bytes
}

#[test]
fn pe_bound_imports_walk_descriptors_and_forwarders() {
    let view = BinaryView::from_bytes("bound.exe", pe_bound_bytes());
    let report = view.bound_imports().expect("PE bound-import directory");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.directory_rva, 0x2000);
    assert_eq!(report.total_modules, 2);
    assert_eq!(report.modules.len(), 2);
    assert_eq!(report.total_forwarders, 2);

    let first = &report.modules[0];
    assert_eq!(first.timestamp, 0x1122_3344);
    assert_eq!(first.offset_module_name, 0x40);
    assert_eq!(first.name, "BOUND.DLL");
    assert_eq!(first.forwarders.len(), 2);
    assert_eq!(first.forwarders[0].timestamp, 0x5566_7788);
    assert_eq!(first.forwarders[0].offset_module_name, 0x50);
    assert_eq!(first.forwarders[0].name, "REF1.DLL");
    assert_eq!(first.forwarders[1].timestamp, 0);
    assert_eq!(first.forwarders[1].name, "REF2.DLL");

    let second = &report.modules[1];
    assert_eq!(second.timestamp, 0x99aa_bbcc);
    assert_eq!(second.offset_module_name, 0x70);
    assert_eq!(second.name, "SECOND.DLL");
    assert!(second.forwarders.is_empty());
}

#[test]
fn pe_bound_imports_flag_unresolvable_names() {
    let mut bytes = pe_bound_bytes();
    put_u16(&mut bytes, 0x404, 0xffff);

    let report = BinaryView::from_bytes("broken.exe", bytes).bound_imports().expect("PE bound-import directory");
    assert!(report.present);
    assert!(report.truncated);
    assert_eq!(report.modules.len(), 2);
    assert_eq!(report.modules[0].name, "");
    assert_eq!(report.modules[1].name, "SECOND.DLL");
}

#[test]
fn pe_bound_imports_report_absence_and_reject_non_pe() {
    let report = BinaryView::from_bytes("plain.exe", pe_bytes()).bound_imports().expect("PE bound-import directory");
    assert!(!report.present);
    assert_eq!(report.total_modules, 0);
    assert!(report.modules.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.bound_imports().unwrap_err().code(), "binary/unsupported");
}

/// `pe_bytes()` plus a two-entry Rich header inside the DOS stub region.
fn pe_rich_bytes() -> Vec<u8> {
    let mut bytes = pe_bytes();
    let key = 0x7788_99AAu32;
    put_u32(&mut bytes, 0x40, 0x536e_6144 ^ key);
    put_u32(&mut bytes, 0x50, ((30729u32 << 16) | 155) ^ key);
    put_u32(&mut bytes, 0x54, 3 ^ key);
    put_u32(&mut bytes, 0x58, ((1u32 << 16) | 216) ^ key);
    put_u32(&mut bytes, 0x5c, 2 ^ key);
    bytes[0x60..0x64].copy_from_slice(b"Rich");
    put_u32(&mut bytes, 0x64, key);
    bytes
}

#[test]
fn pe_rich_header_decodes_xor_entries() {
    let view = BinaryView::from_bytes("rich.exe", pe_rich_bytes());
    let report = view.rich_header().expect("PE Rich header");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.key, 0x7788_99AA);
    assert_eq!(report.dans_offset, 0x40);
    assert_eq!(report.rich_offset, 0x60);
    assert_eq!(report.total, 2);
    assert_eq!(report.entries.len(), 2);

    let first = &report.entries[0];
    assert_eq!(first.comp_id, 155);
    assert_eq!(first.build, 30729);
    assert_eq!(first.count, 3);
    assert_eq!(first.name.as_deref(), Some("Microsoft Visual C++ 14.x (VS2017-2022)"));

    let second = &report.entries[1];
    assert_eq!(second.comp_id, 216);
    assert_eq!(second.build, 1);
    assert_eq!(second.count, 2);
    assert_eq!(second.name.as_deref(), Some("Microsoft C/C++ linker or CRT (VS2017-2022 era)"));
}

#[test]
fn pe_rich_header_flags_malformed_runs() {
    let mut bytes = pe_rich_bytes();
    bytes.copy_within(0x60..0x68, 0x64);
    bytes[0x60] = 0;
    let report = BinaryView::from_bytes("odd.exe", bytes).rich_header().expect("PE Rich header");
    assert!(report.present);
    assert!(report.truncated);
    assert_eq!(report.total, 2);
    assert_eq!(report.entries.len(), 2);

    let mut bytes = pe_rich_bytes();
    put_u32(&mut bytes, 0x40, 0);
    let report = BinaryView::from_bytes("sans.exe", bytes).rich_header().expect("PE Rich header");
    assert!(!report.present);
}

#[test]
fn pe_rich_header_reports_absence_and_rejects_non_pe() {
    let report = BinaryView::from_bytes("plain.exe", pe_bytes()).rich_header().expect("PE Rich header");
    assert!(!report.present);
    assert_eq!(report.total, 0);
    assert!(report.entries.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.rich_header().unwrap_err().code(), "binary/unsupported");
}

/// ELF64 with a `.symtab`, `.strtab` and `.shstrtab` behind five sections.
fn elf64_symtab_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x2400];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 3);
    put_u16(&mut bytes, 18, 0x3e);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, 0x1050);
    put_u64(&mut bytes, 40, 0x40);
    put_u16(&mut bytes, 58, 64);
    put_u16(&mut bytes, 60, 5);
    put_u16(&mut bytes, 62, 4);

    // .text
    put_u32(&mut bytes, 0x80, 1);
    put_u32(&mut bytes, 0x84, 1);
    put_u64(&mut bytes, 0x98, 0x200);
    put_u64(&mut bytes, 0xa0, 0x100);
    // .symtab
    put_u32(&mut bytes, 0xc0, 7);
    put_u32(&mut bytes, 0xc4, 2);
    put_u64(&mut bytes, 0xd8, 0x2000);
    put_u64(&mut bytes, 0xe0, 72);
    put_u32(&mut bytes, 0xe8, 3);
    put_u32(&mut bytes, 0xec, 1);
    put_u64(&mut bytes, 0xf8, 24);
    // .strtab
    put_u32(&mut bytes, 0x100, 15);
    put_u32(&mut bytes, 0x104, 3);
    put_u64(&mut bytes, 0x118, 0x2100);
    put_u64(&mut bytes, 0x120, 0x40);
    // .shstrtab
    put_u32(&mut bytes, 0x140, 23);
    put_u32(&mut bytes, 0x144, 3);
    put_u64(&mut bytes, 0x158, 0x2200);
    put_u64(&mut bytes, 0x160, 0x40);

    bytes[0x2201..0x2207].copy_from_slice(b".text\0");
    bytes[0x2207..0x220f].copy_from_slice(b".symtab\0");
    bytes[0x220f..0x2217].copy_from_slice(b".strtab\0");
    bytes[0x2217..0x2221].copy_from_slice(b".shstrtab\0");

    bytes[0x2100..0x2106].copy_from_slice(b"\0main\0");
    bytes[0x2106..0x210d].copy_from_slice(b"buffer\0");

    // sym1: GLOBAL/FUNC in .text
    put_u32(&mut bytes, 0x2018, 1);
    bytes[0x201c] = 0x12;
    put_u16(&mut bytes, 0x201e, 1);
    put_u64(&mut bytes, 0x2020, 0x1050);
    put_u64(&mut bytes, 0x2028, 42);
    // sym2: WEAK/HIDDEN OBJECT in COMMON
    put_u32(&mut bytes, 0x2030, 6);
    bytes[0x2034] = 0x21;
    bytes[0x2035] = 2;
    put_u16(&mut bytes, 0x2036, 0xfff2);
    put_u64(&mut bytes, 0x2040, 8);
    bytes
}

#[test]
fn elf_static_symbols_list_symtab_entries() {
    let view = BinaryView::from_bytes("symtab.elf", elf64_symtab_bytes());
    let report = view.static_symbols().expect("ELF .symtab");

    assert!(report.present);
    assert!(report.is64);
    assert!(!report.truncated);
    assert_eq!(report.total, 3);
    assert_eq!(report.symbols.len(), 3);

    assert_eq!(report.symbols[0].name, "");
    assert_eq!(report.symbols[0].section, "UND");

    let main = &report.symbols[1];
    assert_eq!(main.name, "main");
    assert_eq!(main.value, 0x1050);
    assert_eq!(main.size, 42);
    assert_eq!(main.symbol_type, "FUNC");
    assert_eq!(main.binding, "GLOBAL");
    assert_eq!(main.visibility, "DEFAULT");
    assert_eq!(main.section, ".text");

    let buffer = &report.symbols[2];
    assert_eq!(buffer.name, "buffer");
    assert_eq!(buffer.size, 8);
    assert_eq!(buffer.symbol_type, "OBJECT");
    assert_eq!(buffer.binding, "WEAK");
    assert_eq!(buffer.visibility, "HIDDEN");
    assert_eq!(buffer.section, "COM");
}

/// ELF32 with the same `.symtab` content in 32-bit layouts.
fn elf32_symtab_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x2400];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 3);
    put_u16(&mut bytes, 18, 3);
    put_u32(&mut bytes, 20, 1);
    put_u32(&mut bytes, 24, 0x1050);
    put_u32(&mut bytes, 32, 0x34);
    put_u16(&mut bytes, 46, 40);
    put_u16(&mut bytes, 48, 5);
    put_u16(&mut bytes, 50, 4);

    // .text
    put_u32(&mut bytes, 0x5c, 1);
    put_u32(&mut bytes, 0x60, 1);
    put_u32(&mut bytes, 0x6c, 0x200);
    put_u32(&mut bytes, 0x70, 0x100);
    // .symtab
    put_u32(&mut bytes, 0x84, 7);
    put_u32(&mut bytes, 0x88, 2);
    put_u32(&mut bytes, 0x94, 0x2000);
    put_u32(&mut bytes, 0x98, 48);
    put_u32(&mut bytes, 0x9c, 3);
    put_u32(&mut bytes, 0xa0, 1);
    put_u32(&mut bytes, 0xa8, 16);
    // .strtab
    put_u32(&mut bytes, 0xac, 15);
    put_u32(&mut bytes, 0xb0, 3);
    put_u32(&mut bytes, 0xbc, 0x2100);
    put_u32(&mut bytes, 0xc0, 0x40);
    // .shstrtab
    put_u32(&mut bytes, 0xd4, 23);
    put_u32(&mut bytes, 0xd8, 3);
    put_u32(&mut bytes, 0xe4, 0x2200);
    put_u32(&mut bytes, 0xe8, 0x40);

    bytes[0x2201..0x2207].copy_from_slice(b".text\0");
    bytes[0x2207..0x220f].copy_from_slice(b".symtab\0");
    bytes[0x220f..0x2217].copy_from_slice(b".strtab\0");
    bytes[0x2217..0x2221].copy_from_slice(b".shstrtab\0");

    bytes[0x2100..0x2106].copy_from_slice(b"\0main\0");
    bytes[0x2106..0x210d].copy_from_slice(b"buffer\0");

    // sym1: GLOBAL/FUNC in .text
    put_u32(&mut bytes, 0x2010, 1);
    put_u32(&mut bytes, 0x2014, 0x1050);
    put_u32(&mut bytes, 0x2018, 42);
    bytes[0x201c] = 0x12;
    put_u16(&mut bytes, 0x201e, 1);
    // sym2: WEAK/HIDDEN OBJECT in COMMON
    put_u32(&mut bytes, 0x2020, 6);
    put_u32(&mut bytes, 0x2028, 8);
    bytes[0x202c] = 0x21;
    bytes[0x202d] = 2;
    put_u16(&mut bytes, 0x202e, 0xfff2);
    bytes
}

#[test]
fn elf32_static_symbols_list_symtab_entries() {
    let view = BinaryView::from_bytes("symtab32.elf", elf32_symtab_bytes());
    let report = view.static_symbols().expect("ELF32 .symtab");

    assert!(report.present);
    assert!(!report.is64);
    assert_eq!(report.total, 3);
    let main = &report.symbols[1];
    assert_eq!(main.name, "main");
    assert_eq!(main.value, 0x1050);
    assert_eq!(main.symbol_type, "FUNC");
    assert_eq!(main.section, ".text");
    assert_eq!(report.symbols[2].section, "COM");
}

#[test]
fn elf_static_symbols_report_absence_and_reject_non_pe() {
    let report = BinaryView::from_bytes("stripped.elf", elf64_bytes()).static_symbols().expect("ELF .symtab");
    assert!(!report.present);
    assert_eq!(report.total, 0);
    assert!(report.symbols.is_empty());

    let pe = BinaryView::from_bytes("sample.exe", pe_bytes());
    assert_eq!(pe.static_symbols().unwrap_err().code(), "binary/unsupported");
}

/// ELF64 with `PT_LOAD`, `PT_INTERP` and `PT_DYNAMIC` program headers.
fn elf_dynamic_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x500];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 2);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, 0x401000);
    put_u64(&mut bytes, 32, 0x40);
    put_u16(&mut bytes, 54, 56);
    put_u16(&mut bytes, 56, 3);

    put_u32(&mut bytes, 0x40, 1);
    put_u32(&mut bytes, 0x44, 4);
    put_u64(&mut bytes, 0x48, 0);
    put_u64(&mut bytes, 0x50, 0x400000);
    put_u64(&mut bytes, 0x60, 0x500);
    put_u64(&mut bytes, 0x68, 0x500);
    put_u64(&mut bytes, 0x70, 0x1000);

    put_u32(&mut bytes, 0x78, 3);
    put_u32(&mut bytes, 0x7c, 4);
    put_u64(&mut bytes, 0x80, 0x200);
    put_u64(&mut bytes, 0x88, 0x400200);
    put_u64(&mut bytes, 0x98, 28);
    put_u64(&mut bytes, 0xa0, 28);
    put_u64(&mut bytes, 0xa8, 1);

    put_u32(&mut bytes, 0xb0, 2);
    put_u32(&mut bytes, 0xb4, 6);
    put_u64(&mut bytes, 0xb8, 0x300);
    put_u64(&mut bytes, 0xc0, 0x400300);
    put_u64(&mut bytes, 0xd0, 128);
    put_u64(&mut bytes, 0xd8, 128);
    put_u64(&mut bytes, 0xe0, 8);

    let interpreter = b"/lib64/ld-linux-x86-64.so.2\0";
    bytes[0x200..0x200 + interpreter.len()].copy_from_slice(interpreter);

    let dynstr = b"\0libc.so.6\0libm.so.6\0libsample.so\0/opt/lib:/usr/lib\0/usr/local/lib\0";
    bytes[0x240..0x240 + dynstr.len()].copy_from_slice(dynstr);

    let entries = [(1u64, 1u64), (1, 11), (14, 21), (15, 34), (29, 52), (5, 0x400240), (10, dynstr.len() as u64), (0, 0)];
    for (index, (tag, value)) in entries.iter().enumerate() {
        let base = 0x300 + index * 16;
        put_u64(&mut bytes, base, *tag);
        put_u64(&mut bytes, base + 8, *value);
    }
    bytes
}

#[test]
fn elf_dynamic_reports_interpreter_needed_and_search_paths() {
    let view = BinaryView::from_bytes("app.elf", elf_dynamic_bytes());
    let report = view.dynamic().expect("ELF dynamic report");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.interpreter.as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
    assert_eq!(report.soname.as_deref(), Some("libsample.so"));
    assert_eq!(report.needed, ["libc.so.6", "libm.so.6"]);
    assert_eq!(report.rpath, ["/opt/lib", "/usr/lib"]);
    assert_eq!(report.runpath, ["/usr/local/lib"]);
    assert_eq!(report.dynamic_entries, 7);
}

#[test]
fn elf_dynamic_reports_static_images_and_rejects_other_containers() {
    let view = BinaryView::from_bytes("static.elf", elf64_bytes());
    let report = view.dynamic().expect("ELF dynamic report");
    assert!(!report.present);
    assert_eq!(report.interpreter, None);
    assert!(report.needed.is_empty());
    assert!(report.rpath.is_empty());

    let pe = BinaryView::from_bytes("app.exe", pe_bytes());
    assert_eq!(pe.dynamic().unwrap_err().code(), "binary/unsupported");
}

#[test]
fn pe_certificates_decode_entries_and_pkcs7_shape() {
    let mut bytes = pe_bytes();
    let (offset, size) = (0x500u32, 0x18u32);
    let directory = 0x98 + 112 + 4 * 8;
    put_u32(&mut bytes, directory, offset);
    put_u32(&mut bytes, directory + 4, size);

    put_u32(&mut bytes, 0x500, 12);
    put_u16(&mut bytes, 0x504, 0x0200);
    put_u16(&mut bytes, 0x506, 2);
    bytes[0x508..0x50c].copy_from_slice(&[0x30, 0x82, 0x00, 0x10]);

    put_u32(&mut bytes, 0x510, 8);
    put_u16(&mut bytes, 0x514, 0x0100);
    put_u16(&mut bytes, 0x516, 1);

    let view = BinaryView::from_bytes("signed.exe", bytes);
    let report = view.certificates().expect("PE certificates");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.total, 2);
    assert_eq!(report.directory_size, 0x18);
    assert_eq!(report.certificates.len(), 2);

    assert_eq!(report.certificates[0].offset, 0x500);
    assert_eq!(report.certificates[0].length, 12);
    assert_eq!(report.certificates[0].revision, "2.0");
    assert_eq!(report.certificates[0].certificate_type, "PKCS_SIGNED_DATA");
    assert_eq!(report.certificates[0].payload_size, 4);
    assert!(report.certificates[0].pkcs7);

    assert_eq!(report.certificates[1].offset, 0x510);
    assert_eq!(report.certificates[1].revision, "1.0");
    assert_eq!(report.certificates[1].certificate_type, "X509");
    assert_eq!(report.certificates[1].payload_size, 0);
    assert!(!report.certificates[1].pkcs7);
}

#[test]
fn pe_certificates_report_absence_and_reject_non_pe() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    let report = view.certificates().expect("PE certificates");
    assert!(!report.present);
    assert_eq!(report.total, 0);
    assert!(report.certificates.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.certificates().unwrap_err().code(), "binary/unsupported");
}

#[test]
fn pe_tls_decodes_callbacks_and_maps_them_through_the_image_base() {
    let view = BinaryView::from_bytes("tls.exe", pe_tls_bytes());
    let report = view.tls().expect("PE TLS");

    assert!(report.present);
    assert!(report.is64);
    assert!(!report.truncated);
    assert_eq!(report.directory_rva, 0x2000);
    assert_eq!(report.directory_size, 40);
    assert_eq!(report.raw_data_start, 0x1_4000_2010);
    assert_eq!(report.raw_data_end, 0x1_4000_2020);
    assert_eq!(report.index_address, 0x1_4000_2030);
    assert_eq!(report.callbacks_address, 0x1_4000_2040);
    assert_eq!(report.callbacks_rva, Some(0x2040));
    assert_eq!(report.size_of_zero_fill, 0x10);
    assert_eq!(report.characteristics, 0x0030_0000);

    assert_eq!(report.callbacks.len(), 2);
    assert_eq!(report.callbacks[0].address, 0x1_4000_1010);
    assert_eq!(report.callbacks[0].rva, Some(0x1010));
    assert_eq!(report.callbacks[0].offset, Some(0x210));
    assert_eq!(report.callbacks[1].rva, Some(0x1020));
    assert_eq!(report.callbacks[1].offset, Some(0x220));
}

#[test]
fn pe_tls_reports_absence_and_rejects_non_pe() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    let report = view.tls().expect("PE TLS");
    assert!(!report.present);
    assert!(report.callbacks.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.tls().unwrap_err().code(), "binary/unsupported");
}

/// `pe_bytes()` plus a PE32+ TLS directory at RVA 0x2000 and two callbacks.
fn pe_tls_bytes() -> Vec<u8> {
    let mut bytes = pe_bytes();
    put_u32(&mut bytes, 0x98 + 112 + 9 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 9 * 8 + 4, 40);

    let base = 0x400;
    let image_base = 0x1_4000_0000u64;
    put_u64(&mut bytes, base, image_base + 0x2010);
    put_u64(&mut bytes, base + 8, image_base + 0x2020);
    put_u64(&mut bytes, base + 16, image_base + 0x2030);
    put_u64(&mut bytes, base + 24, image_base + 0x2040);
    put_u32(&mut bytes, base + 32, 0x10);
    put_u32(&mut bytes, base + 36, 0x0030_0000);

    put_u64(&mut bytes, 0x440, image_base + 0x1010);
    put_u64(&mut bytes, 0x448, image_base + 0x1020);
    put_u64(&mut bytes, 0x450, 0);
    bytes
}

#[test]
fn pe_load_config_decodes_guard_metadata() {
    let view = BinaryView::from_bytes("config.exe", pe_load_config_bytes());
    let report = view.load_config().expect("PE load configuration");

    assert!(report.present);
    assert!(report.is64);
    assert!(!report.truncated);
    assert_eq!(report.size, 0xa0);
    assert_eq!(report.timestamp, 0x0102_0304);
    assert_eq!(report.global_flags_clear, 1);
    assert_eq!(report.global_flags_set, 2);
    assert_eq!(report.critical_section_default_timeout, 1000);
    assert_eq!(report.security_cookie, 0x1_4000_2010);
    assert_eq!(report.se_handler_table, 0x1_4000_2020);
    assert_eq!(report.se_handler_count, 2);
    assert_eq!(report.guard_cf_function_table, 0x1_4000_2040);
    assert_eq!(report.guard_cf_function_count, 4);
    assert_eq!(report.guard_flags, 0x0010_0500);
    assert_eq!(report.guard_flags_text, vec!["CF_INSTRUMENTED", "CF_FUNCTION_TABLE_PRESENT", "RETPOLINE_PRESENT"]);
    assert_eq!(report.code_integrity.flags, 1);
    assert_eq!(report.code_integrity.catalog, 0x1234);
    assert_eq!(report.code_integrity.catalog_offset, 0x800);
}

#[test]
fn pe_load_config_reports_absence_and_rejects_non_pe() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    let report = view.load_config().expect("PE load configuration");
    assert!(!report.present);
    assert!(report.guard_flags_text.is_empty());

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.load_config().unwrap_err().code(), "binary/unsupported");
}

/// `pe_bytes()` plus a PE32+ load configuration table at RVA 0x2000.
fn pe_load_config_bytes() -> Vec<u8> {
    let mut bytes = pe_bytes();
    put_u32(&mut bytes, 0x98 + 112 + 10 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 10 * 8 + 4, 0xa0);

    let base = 0x400;
    let image_base = 0x1_4000_0000u64;
    put_u32(&mut bytes, base, 0xa0);
    put_u32(&mut bytes, base + 4, 0x0102_0304);
    put_u16(&mut bytes, base + 8, 1);
    put_u32(&mut bytes, base + 0x0c, 1);
    put_u32(&mut bytes, base + 0x10, 2);
    put_u32(&mut bytes, base + 0x14, 1000);
    put_u64(&mut bytes, base + 0x18, 0x1000);
    put_u64(&mut bytes, base + 0x20, 0x1_0000);
    put_u64(&mut bytes, base + 0x28, image_base + 0x1010);
    put_u64(&mut bytes, base + 0x30, 0x10_0000);
    put_u64(&mut bytes, base + 0x38, 0x20_0000);
    put_u64(&mut bytes, base + 0x40, 3);
    put_u32(&mut bytes, base + 0x48, 2);
    put_u64(&mut bytes, base + 0x58, image_base + 0x2010);
    put_u64(&mut bytes, base + 0x60, image_base + 0x2020);
    put_u64(&mut bytes, base + 0x68, 2);
    put_u64(&mut bytes, base + 0x70, image_base + 0x1030);
    put_u64(&mut bytes, base + 0x80, image_base + 0x2040);
    put_u64(&mut bytes, base + 0x88, 4);
    put_u32(&mut bytes, base + 0x90, 0x0010_0500);
    put_u16(&mut bytes, base + 0x94, 1);
    put_u16(&mut bytes, base + 0x96, 0x1234);
    put_u32(&mut bytes, base + 0x98, 0x800);
    bytes
}

#[test]
fn macho_code_signature_decodes_the_code_directory() {
    let view = BinaryView::from_bytes("signed", macho_signature_bytes());
    let report = view.code_signature().expect("Mach-O code signature");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.data_offset, 0x200);
    assert_eq!(report.data_size, 0x100);
    assert_eq!(report.magic.as_deref(), Some("embedded-signature"));
    assert_eq!(report.blob_count, Some(1));
    assert_eq!(report.blob_types, vec!["CodeDirectory"]);

    let code = report.code_directory.as_ref().expect("CodeDirectory");
    assert_eq!(code.version, 0x20200);
    assert_eq!(code.flags, 2);
    assert_eq!(code.flag_text, vec!["HARD"]);
    assert_eq!(code.hash_type, "SHA256");
    assert_eq!(code.hash_size, 32);
    assert_eq!(code.page_size, 4096);
    assert_eq!(code.code_limit, 0x1000);
    assert_eq!(code.identifier, "com.example.app");
    assert_eq!(code.team_id.as_deref(), Some("TEAM"));
    assert_eq!(code.code_slots, 2);
    assert_eq!(code.special_slots, 0);
}

#[test]
fn macho_code_signature_reports_absence_and_rejects_non_macho() {
    let mut unsigned = macho_signature_bytes();
    put_u32(&mut unsigned, 16, 0);
    let view = BinaryView::from_bytes("unsigned", unsigned);
    let report = view.code_signature().expect("Mach-O code signature");
    assert!(!report.present);
    assert!(report.code_directory.is_none());

    let pe = BinaryView::from_bytes("app.exe", pe_bytes());
    assert_eq!(pe.code_signature().unwrap_err().code(), "binary/unsupported");
}

/// Mach-O64 with one `LC_CODE_SIGNATURE` and an embedded SuperBlob.
fn macho_signature_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x400];
    bytes[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put_u32(&mut bytes, 4, 0x0100_0007);
    put_u32(&mut bytes, 8, 3);
    put_u32(&mut bytes, 12, 2);
    put_u32(&mut bytes, 16, 1);
    put_u32(&mut bytes, 20, 16);
    put_u32(&mut bytes, 32, 0x1d);
    put_u32(&mut bytes, 36, 16);
    put_u32(&mut bytes, 40, 0x200);
    put_u32(&mut bytes, 44, 0x100);

    put_be_u32(&mut bytes, 0x200, 0xfade_0cc0);
    put_be_u32(&mut bytes, 0x204, 0x100);
    put_be_u32(&mut bytes, 0x208, 1);
    put_be_u32(&mut bytes, 0x20c, 0);
    put_be_u32(&mut bytes, 0x210, 0x20);

    let blob = 0x220;
    put_be_u32(&mut bytes, blob, 0xfade_0c02);
    put_be_u32(&mut bytes, blob + 4, 0x60);
    put_be_u32(&mut bytes, blob + 8, 0x20200);
    put_be_u32(&mut bytes, blob + 12, 2);
    put_be_u32(&mut bytes, blob + 20, 0x40);
    put_be_u32(&mut bytes, blob + 28, 2);
    put_be_u32(&mut bytes, blob + 32, 0x1000);
    bytes[blob + 36] = 32;
    bytes[blob + 37] = 2;
    bytes[blob + 39] = 12;
    put_be_u32(&mut bytes, blob + 48, 0x58);
    bytes[blob + 0x40..blob + 0x4f].copy_from_slice(b"com.example.app");
    bytes[blob + 0x4f] = 0;
    bytes[blob + 0x58..blob + 0x5d].copy_from_slice(b"TEAM\0");
    bytes
}

#[test]
fn elf_segments_decode_the_program_header_table() {
    let view = BinaryView::from_bytes("notes.elf", elf_notes_bytes());
    let report = view.segments().expect("ELF segments");

    assert!(report.present);
    assert!(report.is64);
    assert!(!report.truncated);
    assert_eq!(report.total, 1);
    assert_eq!(report.segments.len(), 1);
    let segment = &report.segments[0];
    assert_eq!(segment.index, 0);
    assert_eq!(segment.segment_type, "PT_NOTE");
    assert_eq!(segment.type_value, 4);
    assert_eq!(segment.offset, 0x200);
    assert_eq!(segment.virtual_address, 0x400200);
    assert_eq!(segment.file_size, 0x80);
    assert_eq!(segment.memory_size, 0x80);
    assert_eq!(segment.flags, 4);
    assert_eq!(segment.flag_text, "R");
    assert_eq!(segment.alignment, 4);
}

#[test]
fn elf_segments_report_absence_and_reject_non_elf() {
    let view = BinaryView::from_bytes("static.elf", elf64_bytes());
    let report = view.segments().expect("ELF segments");
    assert!(!report.present);
    assert_eq!(report.total, 0);
    assert!(report.segments.is_empty());

    let pe = BinaryView::from_bytes("app.exe", pe_bytes());
    assert_eq!(pe.segments().unwrap_err().code(), "binary/unsupported");
}

#[test]
fn elf_notes_decode_build_id_abi_tag_and_properties() {
    let view = BinaryView::from_bytes("notes.elf", elf_notes_bytes());
    let report = view.notes().expect("ELF notes");

    assert!(report.present);
    assert!(!report.truncated);
    assert_eq!(report.source.as_deref(), Some("segments"));
    assert_eq!(report.total, 3);
    assert_eq!(report.notes.len(), 3);
    assert_eq!(report.build_id.as_deref(), Some("0102030405060708090a0b0c0d0e0f1011121314"));

    let abi = report.abi_tag.as_ref().expect("GNU ABI tag");
    assert_eq!(abi.os, "Linux");
    assert_eq!((abi.major, abi.minor, abi.subminor), (6, 8, 0));

    assert_eq!(report.notes[0].owner, "GNU");
    assert_eq!(report.notes[0].note_type, "NT_GNU_BUILD_ID");
    assert_eq!(report.notes[1].note_type, "NT_GNU_ABI_TAG");
    assert_eq!(report.notes[1].description, "Linux 6.8.0");
    assert_eq!(report.notes[2].note_type, "NT_GNU_PROPERTY_TYPE_0");

    assert_eq!(report.properties.len(), 1);
    assert_eq!(report.properties[0].property_type, "X86_FEATURE_1_AND");
    assert_eq!(report.properties[0].data_size, 4);
    assert_eq!(report.properties[0].data, "03000000");
}

#[test]
fn elf_notes_report_absence_and_reject_non_elf() {
    let view = BinaryView::from_bytes("static.elf", elf64_bytes());
    let report = view.notes().expect("ELF notes");
    assert!(!report.present);
    assert_eq!(report.source, None);
    assert_eq!(report.build_id, None);
    assert!(report.notes.is_empty());

    let pe = BinaryView::from_bytes("app.exe", pe_bytes());
    assert_eq!(pe.notes().unwrap_err().code(), "binary/unsupported");
}

/// ELF64 with one `PT_NOTE` segment holding build-id, ABI-tag and property notes.
fn elf_notes_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x300];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_u16(&mut bytes, 16, 2);
    put_u16(&mut bytes, 18, 62);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, 0x401000);
    put_u64(&mut bytes, 32, 0x40);
    put_u16(&mut bytes, 52, 64);
    put_u16(&mut bytes, 54, 56);
    put_u16(&mut bytes, 56, 1);

    put_u32(&mut bytes, 0x40, 4);
    put_u32(&mut bytes, 0x44, 4);
    put_u64(&mut bytes, 0x48, 0x200);
    put_u64(&mut bytes, 0x50, 0x400200);
    put_u64(&mut bytes, 0x60, 0x80);
    put_u64(&mut bytes, 0x68, 0x80);
    put_u64(&mut bytes, 0x70, 4);

    // GNU build id: 20-byte description.
    put_u32(&mut bytes, 0x200, 4);
    put_u32(&mut bytes, 0x204, 20);
    put_u32(&mut bytes, 0x208, 3);
    bytes[0x20c..0x210].copy_from_slice(b"GNU\0");
    for index in 0..20 {
        bytes[0x210 + index] = (index + 1) as u8;
    }

    // GNU ABI tag: os, major, minor, subminor.
    put_u32(&mut bytes, 0x224, 4);
    put_u32(&mut bytes, 0x228, 16);
    put_u32(&mut bytes, 0x22c, 1);
    bytes[0x230..0x234].copy_from_slice(b"GNU\0");
    put_u32(&mut bytes, 0x234, 0);
    put_u32(&mut bytes, 0x238, 6);
    put_u32(&mut bytes, 0x23c, 8);
    put_u32(&mut bytes, 0x240, 0);

    // GNU property: one X86_FEATURE_1_AND entry with IBT + SHSTK.
    put_u32(&mut bytes, 0x244, 4);
    put_u32(&mut bytes, 0x248, 16);
    put_u32(&mut bytes, 0x24c, 5);
    bytes[0x250..0x254].copy_from_slice(b"GNU\0");
    put_u32(&mut bytes, 0x254, 0xc000_0002);
    put_u32(&mut bytes, 0x258, 4);
    put_u32(&mut bytes, 0x25c, 3);
    bytes
}

#[test]
fn pe_mitigations_read_the_optional_header() {
    let mut bytes = pe_bytes();
    put_u16(&mut bytes, 0x98 + 0x46, 0x0160);

    let view = BinaryView::from_bytes("hardened.exe", bytes);
    let report = view.mitigations().expect("PE mitigations");

    assert_eq!(report.dll_characteristics, 0x0160);
    assert!(report.aslr);
    assert!(report.dep);
    assert!(report.high_entropy_va);
    assert!(!report.cfg);
    assert!(!report.force_integrity);
    assert!(!report.no_seh);
    assert!(!report.relocations_present);
    assert!(!report.signed);
    assert!(report.writable_executable_sections.is_empty());
    assert_eq!(report.security_cookie, None);
    assert_eq!(report.guard_flags, None);

    let elf = BinaryView::from_bytes("sample.elf", elf64_bytes());
    assert_eq!(elf.mitigations().unwrap_err().code(), "binary/unsupported");
}

#[test]
fn pe_mitigations_detect_wx_relocations_and_load_config() {
    let mut bytes = pe_bytes();
    bytes.resize(0x800, 0);
    put_u16(&mut bytes, 0x98 + 0x46, 0x0000);
    put_u32(&mut bytes, 0x188 + 36, 0xe000_0020);

    put_u32(&mut bytes, 0x98 + 112 + 5 * 8, 0x1000);
    put_u32(&mut bytes, 0x98 + 112 + 5 * 8 + 4, 12);
    put_u32(&mut bytes, 0x98 + 112 + 4 * 8, 0x700);
    put_u32(&mut bytes, 0x98 + 112 + 4 * 8 + 4, 8);
    put_u32(&mut bytes, 0x98 + 112 + 10 * 8, 0x2000);
    put_u32(&mut bytes, 0x98 + 112 + 10 * 8 + 4, 0x94);

    put_u32(&mut bytes, 0x400, 0x94);
    put_u64(&mut bytes, 0x400 + 0x58, 0x1_4000_1000);
    put_u32(&mut bytes, 0x400 + 0x90, 0x100);

    let view = BinaryView::from_bytes("loose.exe", bytes);
    let report = view.mitigations().expect("PE mitigations");

    assert!(!report.aslr);
    assert!(!report.dep);
    assert!(report.cfg);
    assert!(report.relocations_present);
    assert!(report.signed);
    assert_eq!(report.writable_executable_sections.len(), 1);
    assert_eq!(report.writable_executable_sections[0].name, ".text");
    assert_eq!(report.security_cookie, Some(true));
    assert_eq!(report.guard_flags, Some(0x100));
}

/// An `NSIS` first header followed by two fake archive entries.
fn nsis_overlay() -> Vec<u8> {
    let mut overlay = vec![0u8; 0x20];
    overlay[4..8].copy_from_slice(&[0xef, 0xbe, 0xad, 0xde]);
    overlay[8..20].copy_from_slice(b"NullsoftInst");
    put_u32(&mut overlay, 20, 0x31416);
    overlay.extend_from_slice(b"PK\x03\x04");
    overlay.extend_from_slice(&[0u8; 8]);
    overlay
}

#[test]
fn overlay_reports_an_nsis_installer() {
    let overlay = nsis_overlay();
    let mut bytes = pe_bytes();
    bytes.extend_from_slice(&overlay);

    let report = BinaryView::from_bytes("setup.exe", bytes).overlay().expect("overlay");
    assert!(report.present);
    assert_eq!(report.offset, 0x600);
    assert_eq!(report.size, overlay.len() as u64);
    assert_eq!(report.leading_kind, "nsis");
    assert_eq!(report.container.as_deref(), Some("nsis"));
    assert!(report.ratio > 0.0 && report.ratio < 1.0);
    assert!(report.detail.as_deref().unwrap_or_default().contains("0x31416"));
    assert!(report.signatures.iter().any(|entry| entry.kind == "nsis" && entry.offset == 0x608));
    assert!(report.signatures.iter().any(|entry| entry.kind == "zip" && entry.offset == 0x620));
}

#[test]
fn overlay_names_a_pyinstaller_package() {
    let mut overlay = vec![0x78, 0xda, 0, 0, 0, 0, 0, 0];
    overlay.extend_from_slice(b"PK\x03\x04");
    overlay.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    overlay.extend_from_slice(b"\0\0\0\0python311.dll\0");

    let mut bytes = pe_bytes();
    bytes.extend_from_slice(&overlay);

    let report = BinaryView::from_bytes("onefile.exe", bytes).overlay().expect("overlay");
    assert_eq!(report.leading_kind, "zlib");
    assert_eq!(report.container.as_deref(), Some("pyinstaller"));
    assert!(report.detail.as_deref().unwrap_or_default().contains("python311.dll"));
    assert!(report.signatures.iter().any(|entry| entry.kind == "zip" && entry.offset == 0x608));
    assert!(report.signatures.iter().any(|entry| entry.kind == "pyinstaller" && entry.offset == 0x60c));
}

#[test]
fn overlay_caps_one_signature_family() {
    let mut overlay = Vec::new();
    for _ in 0..10 {
        overlay.extend_from_slice(&[0x1f, 0x8b, 0x08]);
        overlay.extend_from_slice(&[0u8; 5]);
    }
    overlay.extend_from_slice(b"PK\x03\x04");

    let mut bytes = pe_bytes();
    bytes.extend_from_slice(&overlay);

    let report = BinaryView::from_bytes("noisy.exe", bytes).overlay().expect("overlay");
    assert_eq!(report.signatures.iter().filter(|entry| entry.kind == "gzip").count(), 8);
    assert!(report.signatures.iter().any(|entry| entry.kind == "zip"));
    assert!(report.truncated);
}

#[test]
fn overlay_is_absent_without_trailing_bytes() {
    let report = BinaryView::from_bytes("plain.exe", pe_bytes()).overlay().expect("overlay");
    assert!(!report.present);
    assert_eq!(report.leading_kind, "none");
    assert!(report.signatures.is_empty());
    assert!(!report.truncated);
}

#[test]
fn overlay_rejects_non_pe_input() {
    let error = BinaryView::from_bytes("image.elf", elf64_bytes()).overlay().expect_err("unsupported");
    assert_eq!(error.code(), "binary/unsupported");
}

/// Builds a synthetic uncompressed `NSIS` header block with two `File` commands.
fn nsis_block() -> Vec<u8> {
    let mut block = vec![0u8; 139];
    put_u32(&mut block, 0, 0);
    // block table: pages, sections, entries, strings, langtables, ctlcolors, font, data
    put_u32(&mut block, 20, 68); // entries.offset
    put_u32(&mut block, 24, 2); // entries.num
    put_u32(&mut block, 28, 124); // strings.offset
    put_u32(&mut block, 36, 139); // langtables.offset (ends the string table)
    // command 0: File, output = string char 1
    put_u32(&mut block, 68, 20);
    put_u32(&mut block, 68 + 4, 0);
    put_u32(&mut block, 68 + 8, 1);
    put_u32(&mut block, 68 + 12, u32::MAX);
    // command 1: File, output = string char 9
    put_u32(&mut block, 96, 20);
    put_u32(&mut block, 96 + 8, 9);
    put_u32(&mut block, 96 + 12, u32::MAX);
    // string table (latin-1): "", "app.exe", "hello"
    block[124] = 0x00;
    block[125..132].copy_from_slice(b"app.exe");
    block[132] = 0x00;
    block[133..138].copy_from_slice(b"hello");
    block[138] = 0x00;
    block
}

#[test]
fn nsis_decodes_an_uncompressed_container() {
    let block = nsis_block();
    let header_size = block.len() as u32;

    // 28-byte first header, then the framing word, then the header block.
    let mut container = vec![0u8; 32];
    container[4..8].copy_from_slice(&[0xef, 0xbe, 0xad, 0xde]);
    container[8..20].copy_from_slice(b"NullsoftInst");
    put_u32(&mut container, 20, header_size);
    // framing word equal to the header size selects the uncompressed path
    put_u32(&mut container, 28, header_size);
    container.extend_from_slice(&block);

    let mut bytes = pe_bytes();
    let start = bytes.len();
    bytes.extend_from_slice(&container);

    let view = BinaryView::from_bytes("setup.exe", bytes);
    let sniffed = view.unpack(&UnpackOptions::default()).expect("sniff the NSIS container");
    assert!(matches!(sniffed, UnpackReport::Nsis(_)));
    let report = view.unpack(&UnpackOptions { format: UnpackFormat::Nsis, ..UnpackOptions::default() }).expect("nsis");
    let UnpackReport::Nsis(report) = report
    else {
        panic!("the explicit nsis route must answer with an NSIS report");
    };
    assert_eq!(report.header.start_offset as usize, start);
    assert_eq!(report.header.method, "none");
    assert!(!report.header.solid);
    assert!(!report.unicode);
    assert_eq!(report.string_chars, 15);
    assert_eq!(report.strings, vec!["app.exe".to_string(), "hello".to_string()]);
    assert_eq!(report.command_count, 2);
    assert_eq!(report.commands[0].name, "File");
    assert_eq!(report.commands[0].rendered[1], "app.exe");
    assert_eq!(report.files.len(), 2);
    assert_eq!(report.files[0].output, "app.exe");
    assert_eq!(report.files[1].output, "hello");
    assert!(report.files.iter().all(|file| file.data_offset.is_none()));
}

#[test]
fn unpack_rejects_input_without_any_container_signature() {
    let view = BinaryView::from_bytes("plain.exe", pe_bytes());
    let error = view
        .unpack(&UnpackOptions { format: UnpackFormat::Nsis, ..UnpackOptions::default() })
        .expect_err("the PE must not contain an NSIS first header");
    assert_eq!(error.code(), "binary/parse");
    let sniffed = view.unpack(&UnpackOptions::default()).expect_err("the PE must not sniff as a container");
    assert_eq!(sniffed.code(), "binary/parse");
}

#[test]
fn inflate_decodes_a_zlib_stream() {
    // Node.js 24.18.0 `zlib.deflateSync("open-ctf inflate smoke test payload",
    // { level: 6 })`. The plaintext is 35 bytes, SHA-256
    // `94f7cd6d4c42a190d41ab0ba8898e5620390e26d84b52f224e674175cc4de3f2`,
    // Adler-32 `3981774153` (`0xed550d49`).
    let stream = unhex("789ccb2f48cdd34d2e4953c8cc4bcb492c495528cecdcf4e5528492d2e512848acccc94f4c0100ed550d49");

    let mut bytes = vec![0u8; 0x10];
    bytes.extend_from_slice(&stream);
    let view = BinaryView::from_bytes("zlib.bin", bytes);

    let report = view
        .inflate(&InflateOptions { offset: 0x10, format: InflateFormat::Auto, limit: 1024, output: None })
        .expect("inflate");
    assert_eq!(report.format, "zlib");
    assert_eq!(report.output_bytes, 35);
    assert_eq!(report.status, "complete");
    assert!(!report.truncated);
    assert!(report.head_ascii.starts_with("open-ctf inflate smoke test"));
    assert!(report.magic.starts_with("6f 70 65 6e"));

    let capped = view
        .inflate(&InflateOptions { offset: 0x10, format: InflateFormat::Zlib, limit: 8, output: None })
        .expect("capped inflate");
    assert!(capped.truncated);
    assert_eq!(capped.status, "output-limit");
    assert!(capped.output_bytes > 0 && capped.output_bytes <= 8);
}

#[test]
fn inflate_rejects_a_truncated_zlib_trailer() {
    let mut stream = unhex("789ccb2f48cdd34d2e4953c8cc4bcb492c495528cecdcf4e5528492d2e512848acccc94f4c0100ed550d49");
    stream.truncate(stream.len() - 4);

    let error = BinaryView::from_bytes("truncated.bin", stream)
        .inflate(&InflateOptions { offset: 0, format: InflateFormat::Zlib, limit: 1024, output: None })
        .expect_err("a cut zlib stream must not return a partial plaintext as success");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("input-truncated"), "got {}", error.message());
}

#[test]
fn inflate_rejects_a_truncated_raw_deflate_stream() {
    // `03 00` is a valid empty final fixed-Huffman block; keeping only `03`
    // removes the end-of-block symbol.
    let stream = vec![0x03u8];

    let error = BinaryView::from_bytes("truncated-deflate.bin", stream)
        .inflate(&InflateOptions { offset: 0, format: InflateFormat::Raw, limit: 1024, output: None })
        .expect_err("a truncated raw DEFLATE stream must fail");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("input-truncated"), "got {}", error.message());
}

#[test]
fn inflate_rejects_a_bad_gzip_crc32() {
    // Fixed gzip member; the last eight bytes are `CRC-32` and `ISIZE`.
    let mut stream = unhex("1f8b080000000000000a4bafca2c502848acccc94f4c0100cd72f5c00c000000");
    let crc = stream.len() - 6;
    stream[crc] ^= 0xff;

    let error = BinaryView::from_bytes("bad-crc.gz", stream)
        .inflate(&InflateOptions { offset: 0, format: InflateFormat::Gzip, limit: 1024, output: None })
        .expect_err("a gzip CRC-32 mismatch must fail");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("checksum"), "got {}", error.message());
}

#[test]
fn inflate_rejects_a_bad_zlib_adler32() {
    let mut stream = unhex("789ccb2f48cdd34d2e4953c8cc4bcb492c495528cecdcf4e5528492d2e512848acccc94f4c0100ed550d49");
    let last = stream.len() - 1;
    stream[last] ^= 0xff;

    let error = BinaryView::from_bytes("bad-adler.bin", stream)
        .inflate(&InflateOptions { offset: 0, format: InflateFormat::Zlib, limit: 1024, output: None })
        .expect_err("the checksum must reject the stream");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("checksum"));
}

#[test]
fn inflate_decodes_a_gzip_stream_and_writes_the_output() {
    // Node.js 24.18.0 `zlib.gzipSync("gzip payload", { level: 6 })`. The
    // plaintext is 12 bytes, SHA-256
    // `c41d7dd86af0a21741408d75bb6a96a3892f03de479054ae13443cb8628fce64`,
    // CRC-32 `3237311181` (`0xc0f572cd`), ISIZE `12`.
    let stream = unhex("1f8b080000000000000a4bafca2c502848acccc94f4c0100cd72f5c00c000000");

    let view = BinaryView::from_bytes("gzip.bin", stream);
    let output = TempFile::new("inflate-gzip");
    let report = view
        .inflate(&InflateOptions {
            offset: 0,
            format: InflateFormat::Auto,
            limit: 1024,
            output: Some(output.path().to_string_lossy().into_owned()),
        })
        .expect("inflate");

    assert_eq!(report.format, "gzip");
    assert_eq!(report.status, "complete");
    assert_eq!(fs::read(output.path()).expect("read output"), b"gzip payload");
    assert!(report.output.is_some());
}

#[test]
fn inflate_rejects_a_stream_that_does_not_decode() {
    let view = BinaryView::from_bytes("noise.bin", vec![0x78, 0x9c, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00]);
    let output = TempFile::new("inflate-noise");
    let error = view
        .inflate(&InflateOptions {
            offset: 0,
            format: InflateFormat::Zlib,
            limit: 1024,
            output: Some(output.path().to_string_lossy().into_owned()),
        })
        .expect_err("invalid");
    assert_eq!(error.code(), "binary/parse");
    assert!(!output.path().exists());
}

#[test]
fn inflate_rejects_an_empty_range() {
    let view = BinaryView::from_bytes("tiny.bin", vec![0u8; 4]);
    let error =
        view.inflate(&InflateOptions { offset: 4, format: InflateFormat::Auto, limit: 64, output: None }).expect_err("range");
    assert_eq!(error.code(), "binary/range");
}

/// Independent raw/zlib/gzip vectors produced once outside this workspace with
/// Node.js 24.18.0, so no encoder inside this repository can hide a decoder bug.
///
/// - `RAW_HELLO`, `ZLIB_HELLO`, `GZIP_HELLO`: `deflateRawSync`, `deflateSync`
///   and `gzipSync` of `Hello, DEFLATE!` at level 9 (15 plaintext bytes,
///   Adler-32 `633603159`, CRC-32 `32427180`, ISIZE `15`).
/// - `RAW_EMPTY`, `ZLIB_EMPTY`, `GZIP_EMPTY`: the same three encoders of a
///   zero-length payload at level 9 (Adler-32 `1`, CRC-32 `0`, ISIZE `0`).
/// - `RAW_BIG`, `GZIP_BIG`: level 6 of `0123456789abcdef` repeated 8192 times
///   (131072 plaintext bytes over several blocks; CRC-32 `3671360`).
/// - `GZIP_HEADER_FIELDS`: raw Deflate of `data-compression gzip header fields`
///   (35 bytes, CRC-32 `3298751966`) wrapped in a member header carrying
///   `FEXTRA`, `FNAME`, `FCOMMENT` and `FHCRC` `0xe808`.
/// - `GZIP_MULTI`: two gzip members (`first member`, `second member`), 32 and
///   33 bytes.
const RAW_HELLO: &str = "f348cdc9c9d751707175f3710c71550400";
const ZLIB_HELLO: &str = "78daf348cdc9c9d751707175f3710c7155040025c40457";
const GZIP_HELLO: &str = "1f8b080000000000020af348cdc9c9d751707175f3710c71550400acccee010f000000";
const RAW_EMPTY: &str = "0300";
const ZLIB_EMPTY: &str = "78da030000000001";
const GZIP_EMPTY: &str = "1f8b080000000000020a03000000000000000000";
const RAW_BIG: &str = "edc7c901c0100000b09594bac641d97f840e22f9253c31bdb9d4d6c75cdf3ec1ddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddaffd0f";
const GZIP_BIG: &str = "1f8b080000000000000aedc7c901c0100000b09594bac641d97f840e22f9253c31bdb9d4d6c75cdf3ec1ddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddaffd0f4005380000000200";
const GZIP_HEADER_FIELDS: &str = "1f8b081e112233440003070041420300deadbe7061796c6f61642e7478740065787465726e616c20766563746f720008e84b492c49d44dcecf2d284a2d2ececccf5348afca2c50c8484d4c492d5248cb4ccd49290600def59ec423000000";
const GZIP_MULTI: &str =
    "1f8b080000000000020a4bcb2c2a2e51c84dcd4d4a2d0200a2f0308a0c0000001f8b080000000000020a2b4e4dcecf4b51c84dcd4d4a2d02002474fa9f0d000000";

/// Raw Deflate of `the quick brown fox jumps over the lazy dog. ` repeated 60
/// times (2700 plaintext bytes) with a dynamic Huffman block.
const DYNAMIC_FOX: &str =
    "edcadb1540301405d1564e057a2282785d22f1aa9ea5069ff3396b76eabcd61cdca02ada31abb1537d9e964db6fba8f4eeb1bc2fd5d6165f81c16030180c0683c13fe107";

fn inflate_options(format: InflateFormat, limit: usize) -> InflateOptions {
    InflateOptions { offset: 0, format, limit, output: None }
}

#[test]
fn inflate_decodes_independent_vectors_and_detects_the_envelope() {
    for (vector, format) in [(RAW_HELLO, "raw"), (ZLIB_HELLO, "zlib"), (GZIP_HELLO, "gzip")] {
        let view = BinaryView::from_bytes("vector.bin", unhex(vector));
        let report = view.inflate(&inflate_options(InflateFormat::Auto, 1024)).expect("reference vector");
        assert_eq!(report.format, format, "auto must pick {format}");
        assert_eq!(report.status, "complete");
        assert_eq!(report.output_bytes, 15);
        assert_eq!(report.head_ascii, "Hello, DEFLATE!");
        assert!(!report.truncated);
    }
}

#[test]
fn inflate_decodes_empty_payloads_in_every_envelope() {
    for vector in [RAW_EMPTY, ZLIB_EMPTY, GZIP_EMPTY] {
        let view = BinaryView::from_bytes("empty.bin", unhex(vector));
        let report = view.inflate(&inflate_options(InflateFormat::Auto, 1024)).expect("empty payload");
        assert_eq!(report.output_bytes, 0);
        assert_eq!(report.status, "complete");
        assert_eq!(report.magic, "");
        assert_eq!(report.head_ascii, "");
    }
}

#[test]
fn inflate_decodes_multi_block_payloads() {
    for vector in [RAW_BIG, GZIP_BIG] {
        let view = BinaryView::from_bytes("big.bin", unhex(vector));
        let report = view.inflate(&inflate_options(InflateFormat::Auto, 1 << 20)).expect("multi-block payload");
        assert_eq!(report.output_bytes, 131_072);
        assert_eq!(report.status, "complete");
        assert_eq!(report.head_ascii, "0123456789abcdef0123456789abcdef");
    }
}

#[test]
fn inflate_decodes_a_dynamic_huffman_block() {
    let view = BinaryView::from_bytes("dynamic.bin", unhex(DYNAMIC_FOX));
    let report = view.inflate(&inflate_options(InflateFormat::Raw, 1 << 20)).expect("dynamic block");
    assert_eq!(report.output_bytes, 2700);
    assert_eq!(report.status, "complete");
    assert!(report.head_ascii.starts_with("the quick brown fox jumps over"), "got {}", report.head_ascii);
}

#[test]
fn inflate_ignores_bytes_after_the_selected_member() {
    for vector in [RAW_HELLO, ZLIB_HELLO, GZIP_HELLO] {
        let mut bytes = unhex(vector);
        bytes.extend_from_slice(b"TRAIL");
        let view = BinaryView::from_bytes("trailing.bin", bytes);
        let report = view.inflate(&inflate_options(InflateFormat::Auto, 1024)).expect("trailing bytes");
        assert_eq!(report.output_bytes, 15);
        assert_eq!(report.status, "complete");
    }

    let view = BinaryView::from_bytes("multi.gz", unhex(GZIP_MULTI));
    let report = view.inflate(&inflate_options(InflateFormat::Gzip, 1024)).expect("first member");
    assert_eq!(report.output_bytes, 12);
    assert_eq!(report.head_ascii, "first member");
    assert_eq!(report.status, "complete");
}

#[test]
fn inflate_verifies_gzip_optional_header_fields() {
    let vector = unhex(GZIP_HEADER_FIELDS);
    let view = BinaryView::from_bytes("fields.gz", vector.clone());
    let report = view.inflate(&inflate_options(InflateFormat::Gzip, 1024)).expect("header fields");
    assert_eq!(report.output_bytes, 35);
    assert_eq!(report.head_ascii, "data-compression gzip header fie");
    assert_eq!(report.status, "complete");

    let mut broken = vector;
    broken[47] ^= 0xff;
    let error = BinaryView::from_bytes("bad-fhcrc.gz", broken)
        .inflate(&inflate_options(InflateFormat::Gzip, 1024))
        .expect_err("a broken FHCRC must fail before the payload is emitted");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("checksum"), "got {}", error.message());
}

#[test]
fn inflate_rejects_length_and_envelope_mismatches() {
    let mut gzip = unhex(GZIP_HELLO);
    let isize_at = gzip.len() - 4;
    gzip[isize_at] ^= 0xff;
    let error = BinaryView::from_bytes("isize.gz", gzip)
        .inflate(&inflate_options(InflateFormat::Gzip, 1024))
        .expect_err("a gzip ISIZE mismatch must fail");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("invalid"), "got {}", error.message());

    // CMF 0x78 needs FLG ≡ 1 (mod 31); 0x20 sets FDICT.
    let error = BinaryView::from_bytes("fdict.z", vec![0x78u8, 0x20, 0, 0, 0, 0])
        .inflate(&inflate_options(InflateFormat::Zlib, 1024))
        .expect_err("a preset dictionary is unsupported");
    assert_eq!(error.code(), "binary/parse");

    // CMF 0x88 declares CINFO 8, a window Deflate cannot honour.
    let error = BinaryView::from_bytes("window.z", vec![0x88u8, 28, 0, 0, 0, 0])
        .inflate(&inflate_options(InflateFormat::Zlib, 1024))
        .expect_err("an out-of-range window declaration must fail");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("invalid"), "got {}", error.message());
}

#[test]
fn inflate_reports_the_output_limit_on_a_partial_prefix() {
    let view = BinaryView::from_bytes("big-limited.bin", unhex(RAW_BIG));
    let report = view.inflate(&inflate_options(InflateFormat::Raw, 1000)).expect("bounded prefix");
    assert_eq!(report.output_bytes, 791);
    assert_eq!(report.status, "output-limit");
    assert_eq!(report.limit, 1000);
    assert!(report.truncated);
    assert!(report.head_ascii.starts_with("0123456789abcdef"));
}

/// Standalone Brotli streams Tauri embeds, produced once outside this repository
/// with Node.js 24.18.0
/// `zlib.brotliCompressSync(payload, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 9 } })`.
///
/// Each vector records its plaintext SHA-256 and decoded length, so the fixture
/// never depends on an encoder in this workspace:
///
/// - `TAURI_INDEX_HTML_STREAM`: 46 plaintext bytes, SHA-256
///   `9a042df3871c5fb2ecf58ab0e13cd9ef5ada81304bc782ed49827fd5707258ce`.
/// - `TAURI_APP_JS_STREAM`: 21 plaintext bytes, SHA-256
///   `f4b457f23429ca4f1afb44665306b56e6fa9deb620fc3eed01619fe328f65100`.
/// - `TAURI_ICON_PNG_STREAM`: 14 plaintext bytes, SHA-256
///   `84b15eaf2db8997aa5ba96d6ca7e29a6d30cb44e5a802d80033b122928b185c2`.
/// - `TAURI_HELLO_HTML_STREAM`: 27 plaintext bytes, SHA-256
///   `74262fd91e8cd47ae659a23a3856472937d0fd35dc6f4627e30d3f38b6040a8b`.
/// - `TAURI_TRAVERSAL_STREAM`: 17 plaintext bytes, SHA-256
///   `48d57bc3fcbd608b890753e317c6ede778a0fa0e4d8e933f601e8adf38a8f853`.
const TAURI_INDEX_HTML_STREAM: &str = "1b2d0000a45e7860030e1cd22ca4878db1295fbcfd9e983dbc65eee51501";
const TAURI_APP_JS_STREAM: &str = "0b0a80636f6e736f6c652e6c6f672822746175726922293b03";
const TAURI_ICON_PNG_STREAM: &str = "8b068089504e470d0a1a0a00010203040503";
const TAURI_HELLO_HTML_STREAM: &str = "1b1a0000a45f787ce0e426a208539377e02d4f0e";
const TAURI_TRAVERSAL_STREAM: &str = "0b088074726176657273616c207061796c6f616403";

/// One embedded asset fixture: its key, the decoded plaintext and the fixed
/// Brotli stream Node.js produced from it.
struct TauriFixture {
    key: &'static str,
    plaintext: Vec<u8>,
    stream: Vec<u8>,
}

/// Builds a 1:1 virtual-address container holding one interleaved
/// `[key_ptr, key_len, blob_ptr, blob_len, ...]` table in noise.
fn tauri_container(payloads: &[TauriFixture]) -> Vec<u8> {
    let mut data = vec![0_u8; 512];
    let mut records: Vec<(u64, u64, u64, u64)> = Vec::new();
    for fixture in payloads {
        let key_offset = data.len() as u64;
        data.extend_from_slice(fixture.key.as_bytes());
        while data.len() % 8 != 0 {
            data.push(0);
        }
        let blob_offset = data.len() as u64;
        data.extend_from_slice(&fixture.stream);
        records.push((key_offset, fixture.key.len() as u64, blob_offset, fixture.stream.len() as u64));
    }
    while data.len() % 32 != 0 {
        data.push(0);
    }
    for (key_pointer, key_length, blob_pointer, blob_length) in records {
        data.extend_from_slice(&key_pointer.to_le_bytes());
        data.extend_from_slice(&key_length.to_le_bytes());
        data.extend_from_slice(&blob_pointer.to_le_bytes());
        data.extend_from_slice(&blob_length.to_le_bytes());
    }
    data.extend_from_slice(&[0x41_u8; 64]);
    data
}

fn tauri_payloads() -> Vec<TauriFixture> {
    vec![
        TauriFixture {
            key: "/index.html",
            plaintext: b"<!doctype html><html><body>hello</body></html>".to_vec(),
            stream: unhex(TAURI_INDEX_HTML_STREAM),
        },
        TauriFixture {
            key: "/assets/app.js",
            plaintext: b"console.log(\"tauri\");".to_vec(),
            stream: unhex(TAURI_APP_JS_STREAM),
        },
        TauriFixture {
            key: "/icon.png",
            plaintext: vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
            stream: unhex(TAURI_ICON_PNG_STREAM),
        },
    ]
}

/// Identity virtual-address map: the recorded address is the file offset.
fn identity_resolver(data: &[u8]) -> impl Fn(u64) -> Option<usize> + '_ {
    move |address| usize::try_from(address).ok().filter(|offset| *offset < data.len())
}

#[test]
fn tauri_assets_recovers_the_interleaved_table() {
    let payloads = tauri_payloads();
    let data = tauri_container(&payloads);
    let resolve = identity_resolver(&data);
    let report = scan_assets(&data, &resolve, &TauriAssetsOptions::default()).expect("scan");

    assert_eq!(report.total, payloads.len());
    assert!(!report.truncated);
    assert!(report.output_dir.is_none());
    let keys: Vec<&str> = report.assets.iter().map(|asset| asset.key.as_str()).collect();
    assert_eq!(keys, vec!["/index.html", "/assets/app.js", "/icon.png"]);
    for (asset, fixture) in report.assets.iter().zip(&payloads) {
        assert_eq!(asset.decompressed_len, fixture.plaintext.len());
    }
    assert!(report.assets[0].preview.contains("<html>"));
    assert!(report.assets[2].preview.is_empty(), "binary payloads keep an empty preview");
}

#[test]
fn tauri_assets_writes_files_and_cuts_at_the_limit() {
    let payloads = tauri_payloads();
    let data = tauri_container(&payloads);
    let resolve = identity_resolver(&data);
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("open-ctf-{}-{id}-tauri", std::process::id()));
    let report = scan_assets(
        &data,
        &resolve,
        &TauriAssetsOptions { output_dir: Some(dir.display().to_string()), ..TauriAssetsOptions::default() },
    )
    .expect("scan with output");

    let written = report.assets[1].file.as_ref().expect("asset file").replace('\\', "/");
    assert!(written.ends_with("/assets/app.js"), "the key path is mirrored: {written}");
    assert_eq!(fs::read(&written).expect("read asset file"), payloads[1].plaintext);
    fs::remove_dir_all(&dir).expect("cleanup");

    let cut = scan_assets(&data, &resolve, &TauriAssetsOptions { limit: Some(1), ..TauriAssetsOptions::default() })
        .expect("cut scan");
    assert_eq!(cut.assets.len(), 1);
    assert_eq!(cut.total, 3);
    assert!(cut.truncated);

    let clamped = scan_assets(&data, &resolve, &TauriAssetsOptions { limit: Some(9_999), ..TauriAssetsOptions::default() })
        .expect("clamped scan");
    assert_eq!(clamped.assets.len(), 3);
    assert!(!clamped.truncated);
}

#[test]
fn tauri_assets_finds_no_table_in_flat_data() {
    let data: Vec<u8> = (0..4096_u32).map(|index| (index % 251) as u8).collect();
    let resolve = identity_resolver(&data);
    let report = scan_assets(&data, &resolve, &TauriAssetsOptions::default()).expect("noise scan");
    assert!(report.assets.is_empty());
    assert_eq!(report.total, 0);
    assert!(!report.truncated);
}

#[test]
fn tauri_assets_refuses_unsafe_asset_keys() {
    let payloads = vec![
        TauriFixture {
            key: "/index.html",
            plaintext: b"<!doctype html><p>hello</p>".to_vec(),
            stream: unhex(TAURI_HELLO_HTML_STREAM),
        },
        TauriFixture { key: "/../evil.txt", plaintext: b"traversal payload".to_vec(), stream: unhex(TAURI_TRAVERSAL_STREAM) },
    ];
    let data = tauri_container(&payloads);
    let resolve = identity_resolver(&data);
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("open-ctf-{}-{id}-tauri-bad", std::process::id()));
    let error = scan_assets(
        &data,
        &resolve,
        &TauriAssetsOptions { output_dir: Some(dir.display().to_string()), ..TauriAssetsOptions::default() },
    )
    .expect_err("a traversal key must be refused");
    assert_eq!(error.code(), "binary/parse");
    let _ = fs::remove_dir_all(&dir);
}

/// The JSON header of the synthetic asar fixture.
const ASAR_JSON: &str = concat!(
    r#"{"files":{"a.txt":{"size":"13","offset":"0"},"dir":{"files":{"b.txt":"#,
    r#"{"size":"4","offset":"13"}}},"loose.txt":{"size":"7","offset":"0","unpacked":true}}}"#
);

/// The packed data blob referenced by [`ASAR_JSON`].
const ASAR_DATA: &[u8] = b"alpha-payloadbeta";

/// Assembles a minimal asar archive: four header words, the JSON, the data blob.
fn asar_bytes() -> Vec<u8> {
    let json = ASAR_JSON.as_bytes();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&((8 + json.len()) as u32).to_le_bytes());
    bytes.extend_from_slice(&((json.len() + 4) as u32).to_le_bytes());
    bytes.extend_from_slice(&(json.len() as u32).to_le_bytes());
    bytes.extend_from_slice(json);
    bytes.extend_from_slice(ASAR_DATA);
    bytes
}

#[test]
fn asar_lists_the_header_tree() {
    let file = TempFile::new("asar");
    file.write(&asar_bytes());
    let view = BinaryView::open(file.path()).expect("open asar");
    let sniffed = view.unpack(&UnpackOptions::default()).expect("sniff the asar archive");
    assert!(matches!(sniffed, UnpackReport::Asar(_)));
    let report = view.unpack(&UnpackOptions { format: UnpackFormat::Asar, ..UnpackOptions::default() }).expect("decode asar");
    let UnpackReport::Asar(report) = report
    else {
        panic!("the explicit asar route must answer with an asar report");
    };

    let json_len = ASAR_JSON.len() as u64;
    assert_eq!(report.header.start_offset, 0);
    assert_eq!(report.header.data_start, 16 + json_len);
    assert_eq!(report.entry_count, 3);
    assert_eq!(report.directory_count, 1);
    assert_eq!(report.packed_bytes, 17);
    assert!(!report.truncated);

    let paths: Vec<&str> = report.entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(paths, vec!["a.txt", "dir/b.txt", "loose.txt"]);
    assert_eq!(report.entries[0].offset, Some(16 + json_len));
    assert_eq!(report.entries[1].offset, Some(16 + json_len + 13));
    assert!(report.entries[2].unpacked);
    assert_eq!(report.entries[2].offset, None, "unpacked entries carry no packed bytes");

    let packed = view.read_bytes(16 + json_len, 13).expect("read packed bytes");
    assert_eq!(packed, b"alpha-payload".as_slice());

    let cut = view
        .unpack(&UnpackOptions { format: UnpackFormat::Asar, entries_limit: 1, ..UnpackOptions::default() })
        .expect("cut listing");
    let UnpackReport::Asar(cut) = cut
    else {
        panic!("the explicit asar route must answer with an asar report");
    };
    assert_eq!(cut.entries.len(), 1);
    assert!(cut.truncated);
}

#[test]
fn asar_extracts_packed_entries() {
    let file = TempFile::new("asar-extract");
    file.write(&asar_bytes());
    let view = BinaryView::open(file.path()).expect("open asar");
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("open-ctf-{}-{id}-asar", std::process::id()));

    let report = view
        .unpack(&UnpackOptions {
            format: UnpackFormat::Asar,
            extract_dir: Some(dir.display().to_string()),
            ..UnpackOptions::default()
        })
        .expect("decode with extraction");
    let UnpackReport::Asar(report) = report
    else {
        panic!("the explicit asar route must answer with an asar report");
    };

    let written = report.entries[1].extracted.as_ref().expect("nested entry").replace('\\', "/");
    assert!(written.ends_with("/dir/b.txt"), "the archive path is mirrored: {written}");
    assert_eq!(fs::read(&written).expect("read entry"), b"beta");
    assert!(report.entries[2].extracted.is_none(), "unpacked entries are not written");
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn asar_rejects_a_non_asar_input() {
    let file = TempFile::new("asar-bad");
    file.write(&pe_bytes());
    let view = BinaryView::open(file.path()).expect("open PE");
    let error = view.unpack(&UnpackOptions { format: UnpackFormat::Asar, ..UnpackOptions::default() }).unwrap_err();
    assert_eq!(error.code(), "binary/parse");
}

/// Assembles a minimal valid empty 7z container: signature, version 0.4 and a
/// start header that announces a zero-length next header.
fn sevenz_bytes() -> Vec<u8> {
    let mut bytes = vec![0u8; 32];
    bytes[..6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    bytes[6] = 0x00;
    bytes[7] = 0x04;
    bytes
}

#[test]
fn unpack_indexes_a_sevenz_container() {
    let file = TempFile::new("sevenz");
    file.write(&sevenz_bytes());
    let view = BinaryView::open(file.path()).expect("open 7z");
    let sniffed = view.unpack(&UnpackOptions::default()).expect("sniff the 7z container");
    let UnpackReport::SevenZ(report) = sniffed
    else {
        panic!("the 7z signature must win the auto sniff");
    };
    assert_eq!(report.start_offset, 0);
    assert_eq!(report.version, "0.4");
    assert_eq!(report.entry_count, 0);
    assert_eq!(report.folder_count, 0);
    assert_eq!(report.total_unpack_size, 0);
    assert!(report.methods.is_empty());
    assert!(!report.truncated);

    let explicit =
        view.unpack(&UnpackOptions { format: UnpackFormat::SevenZ, ..UnpackOptions::default() }).expect("explicit 7z route");
    let UnpackReport::SevenZ(explicit) = explicit
    else {
        panic!("the explicit 7z route must answer with a 7z report");
    };
    assert_eq!(explicit.entry_count, 0);
}

#[test]
fn unpack_rejects_a_non_sevenz_input_on_the_explicit_route() {
    let file = TempFile::new("sevenz-bad");
    file.write(&pe_bytes());
    let view = BinaryView::open(file.path()).expect("open PE");
    let error = view.unpack(&UnpackOptions { format: UnpackFormat::SevenZ, ..UnpackOptions::default() }).unwrap_err();
    assert_eq!(error.code(), "binary/parse");
}

#[test]
fn unpack_rejects_a_truncated_sevenz_signature_header() {
    let mut bytes = b"7z\xbc\xaf\x27\x1c".to_vec();
    bytes.extend_from_slice(&[0, 0]);

    let view = BinaryView::from_bytes("truncated.7z", bytes);
    let error = view.unpack(&UnpackOptions { format: UnpackFormat::SevenZ, ..UnpackOptions::default() }).unwrap_err();
    assert_eq!(error.code(), "binary/parse");
}

/// Plaintext of the first `marshal` module in the fixed `PYZ` image.
const MODULE_ONE: &[u8] = b"\xe3\x00\x00\x00\x00first module marshal";

/// Plaintext of the second `marshal` module in the fixed `PYZ` image.
const MODULE_TWO: &[u8] = b"\xe3\x00\x00\x00\x00second module marshal";

/// Plaintext of the compressed data entry in the fixed `CArchive`.
const PYI_PAYLOAD: &[u8] = b"compressible compressible compressible data";

/// Fixed `PYZ` image: `PYZ\0` header, two zlib-stored `marshal` modules and the
/// `marshal` module dictionary.
///
/// Produced once from Node.js 24.18.0 `zlib.deflateSync` at level 6 for the two
/// module streams (module plaintext SHA-256
/// `d32ea28378521c333c08faea9784773eeda7daee7ab82a63ba5ac0a58c0579d6` and
/// `ae950ee72dc3be8e433d5bbdd1664dd9b68f05d0fd99c7261cdca8a0b986dcfd`).
const PYZ_IMAGE: &str = "50595A00CB0D0D0A0000004F789C7BCCC0C0C0909659545CA2909B9F529A93AA909B58549C91980300689008BA789C7BCCC0C0C0509C9A9C9F97A2909B9F529A93AA909B58549C9198030070D2090E7B5A0B626173655F6D6F64756C65280300000046690C00000069210000005A07706B672E6D6F64280300000054692D000000692200000030";

/// Fixed `CArchive` bundle: fake bootloader prefix, a raw script, one
/// zlib-compressed data entry and one zlib-compressed `PYZ` image, followed by
/// the `MEI` cookie.
///
/// Every zlib stream is Node.js 24.18.0 `zlib.deflateSync` output at level 6.
/// The data-entry plaintext SHA-256 is
/// `23ba6d67a46d5824daebedcb2190752c2ea54c1773d8125598b116ce5dde6b1f`.
const PYZ_CARCHIVE: &str = "4D5A90002066616B6520626F6F746C6F6164657220707265666978E3000000006D61696E20736372697074206D61727368616C789C4BCECF2D284A2D2ECE4CCA495548C6C949492C4904007D581113789C0B888C6238CDCBCBC5C0C0E05F31A7FACC810307264C8B0C89593461F6FCA05993574D981D113267E20C66868C091CBBA00A02E6CC9A337F3A868A824B9C7CD551DC4989C5A9F1B9F929A539A91ACC0C0C0C6E993C0C0C0C998A0C0C0C51EC05D9E97AB9F9296089904C5D9084120303830100F802302B0000001A00000000000000180000001800736D61696E2E7079000000001E000000180000002B0000001C01647061796C6F61642E62696E000000001D000000340000008700000079017A50595A2D30302E70797A004D45490C0B0A0B0E0000011A000000AD0000005500000138";

/// The fixed `PYZ` image plus the two module plaintexts.
fn pyz_image() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (unhex(PYZ_IMAGE), MODULE_ONE.to_vec(), MODULE_TWO.to_vec())
}

/// The fixed bootloader-plus-`CArchive` bundle plus the two module plaintexts.
fn pyinstaller_bytes() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (unhex(PYZ_CARCHIVE), MODULE_ONE.to_vec(), MODULE_TWO.to_vec())
}

#[test]
fn unpack_indexes_a_pyinstaller_carchive_and_its_pyz() {
    let (bytes, _, _) = pyinstaller_bytes();
    let file = TempFile::new("pyi");
    file.write(&bytes);
    let view = BinaryView::open(file.path()).expect("open the bundle");

    let sniffed = view.unpack(&UnpackOptions::default()).expect("sniff the CArchive");
    let UnpackReport::Pyinstaller(report) = sniffed
    else {
        panic!("the sniff must resolve to PyInstaller");
    };
    assert_eq!(report.archive_kind, "carchive");
    assert_eq!(report.version.as_deref(), Some("3.12"));
    assert_eq!(report.entry_count, 3);
    assert_eq!(report.entries.len(), 3);
    assert_eq!(report.entries[0].kind, "script");
    assert_eq!(report.entries[0].name, "main.py");
    assert!(!report.entries[0].compressed);
    assert_eq!(report.entries[1].kind, "data");
    assert!(report.entries[1].compressed);
    assert_eq!(report.entries[2].typecode, "z");
    assert_eq!(report.entries[2].module_count, Some(2));
    assert_eq!(report.entries[2].modules[0].name, "base_module");
    assert!(!report.entries[2].modules[0].is_package);
    assert_eq!(report.entries[2].modules[1].name, "pkg.mod");
    assert!(report.entries[2].modules[1].is_package);
    assert!(!report.truncated);

    let explicit = view
        .unpack(&UnpackOptions { format: UnpackFormat::Pyinstaller, entries_limit: 2, ..UnpackOptions::default() })
        .expect("explicit CArchive route");
    let UnpackReport::Pyinstaller(report) = explicit
    else {
        panic!("the explicit route must answer with a PyInstaller report");
    };
    assert_eq!(report.entries.len(), 2);
    assert!(report.truncated);
}

#[test]
fn unpack_indexes_a_standalone_pyz_archive() {
    let (pyz, _, _) = pyz_image();
    let file = TempFile::new("pyz");
    file.write(&pyz);
    let view = BinaryView::open(file.path()).expect("open the PYZ");

    let sniffed = view.unpack(&UnpackOptions::default()).expect("sniff the PYZ");
    let UnpackReport::Pyinstaller(report) = sniffed
    else {
        panic!("the sniff must resolve to PyInstaller");
    };
    assert_eq!(report.archive_kind, "pyz");
    assert_eq!(report.python.as_deref(), Some("CPython 3.12"));
    assert_eq!(report.entry_count, 2);
    assert_eq!(report.modules[0].name, "base_module");
    assert_eq!(report.modules[1].name, "pkg.mod");
}

#[test]
fn pyinstaller_extracts_entries_and_pyz_modules() {
    let (bytes, module_one, module_two) = pyinstaller_bytes();
    let file = TempFile::new("pyi-extract");
    file.write(&bytes);
    let view = BinaryView::open(file.path()).expect("open the bundle");
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("open-ctf-{id}-pyi"));

    let report = view
        .unpack(&UnpackOptions {
            format: UnpackFormat::Pyinstaller,
            extract_dir: Some(dir.display().to_string()),
            ..UnpackOptions::default()
        })
        .expect("decode with extraction");
    let UnpackReport::Pyinstaller(report) = report
    else {
        panic!("the explicit route must answer with a PyInstaller report");
    };

    let script = report.entries[0].extracted.as_ref().expect("script entry").replace('\\', "/");
    assert!(script.ends_with("/main.py"), "the entry name is mirrored: {script}");
    assert_eq!(fs::read(&script).expect("read script"), b"\xe3\x00\x00\x00\x00main script marshal");
    let payload = report.entries[1].extracted.as_ref().expect("data entry").replace('\\', "/");
    assert_eq!(fs::read(&payload).expect("read payload"), PYI_PAYLOAD);
    assert!(report.entries[2].extracted.is_none(), "the PYZ blob itself is not written");
    let modules = &report.entries[2].modules;
    let first = modules[0].extracted.as_ref().expect("module one").replace('\\', "/");
    assert!(first.ends_with("/PYZ-00.pyz/base_module.pyc"), "modules land under the PYZ name: {first}");
    assert_eq!(fs::read(&first).expect("read module one"), module_one);
    let second = modules[1].extracted.as_ref().expect("module two").replace('\\', "/");
    assert_eq!(fs::read(&second).expect("read module two"), module_two);
    fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn unpack_rejects_a_broken_pyinstaller_cookie() {
    let (mut bytes, _, _) = pyinstaller_bytes();
    // Claim a package longer than the file.
    let cookie = bytes.len() - 16;
    bytes[cookie..cookie + 4].copy_from_slice(&(u32::MAX).to_be_bytes());
    let file = TempFile::new("pyi-bad");
    file.write(&bytes);
    let view = BinaryView::open(file.path()).expect("open the bundle");
    let error = view.unpack(&UnpackOptions { format: UnpackFormat::Pyinstaller, ..UnpackOptions::default() }).unwrap_err();
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("package length"), "the message names the field: {}", error.message());

    let plain = TempFile::new("pyi-none");
    plain.write(&pe_bytes());
    let view = BinaryView::open(plain.path()).expect("open the PE");
    let error = view.unpack(&UnpackOptions { format: UnpackFormat::Pyinstaller, ..UnpackOptions::default() }).unwrap_err();
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("cookie"), "the message names the cookie: {}", error.message());
}

/// Writes one raw little-endian word of a code object header field.
fn marshal_word(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Writes a `marshal` small int object.
fn marshal_small_int(out: &mut Vec<u8>, value: i8) {
    out.push(b'b');
    out.push(value as u8);
}

/// Writes a `marshal` none object.
fn marshal_none(out: &mut Vec<u8>) {
    out.push(b'N');
}

/// Writes an interned short ASCII string; the parser records it as a ref.
fn marshal_string(out: &mut Vec<u8>, text: &str) {
    out.push(b'Z');
    out.push(text.len() as u8);
    out.extend_from_slice(text.as_bytes());
}

/// Writes a `marshal` string reference to an earlier interned object.
fn marshal_ref(out: &mut Vec<u8>, index: i32) {
    out.push(b'r');
    out.extend_from_slice(&index.to_le_bytes());
}

/// Writes a `marshal` bytes object.
fn marshal_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b's');
    out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Writes a `marshal` tuple of exactly `count` items from encoded `bytes`.
fn marshal_tuple(out: &mut Vec<u8>, count: usize, bytes: &[u8]) {
    out.push(b'(');
    out.extend_from_slice(&(count as i32).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Writes the empty 3.11+ `localsplus` pair for the locals tables.
fn marshal_localsplus(out: &mut Vec<u8>) {
    out.push(b')');
    out.push(0);
    marshal_bytes(out, &[]);
}

/// Field values of one synthetic 3.11 code object.
struct CodeSpec<'a> {
    stacksize: i32,
    flags: i32,
    code: &'a [u8],
    consts_count: usize,
    consts: &'a [u8],
    names_count: usize,
    names: &'a [u8],
    filename: &'a str,
    name: &'a str,
    qualname: &'a [u8],
    firstlineno: i32,
}

/// Writes one 3.11 code object with the fixed field order.
fn marshal_code(out: &mut Vec<u8>, spec: &CodeSpec<'_>) {
    out.push(0xE3);
    marshal_word(out, 0);
    marshal_word(out, 0);
    marshal_word(out, 0);
    marshal_word(out, spec.stacksize);
    marshal_word(out, spec.flags);
    marshal_bytes(out, spec.code);
    marshal_tuple(out, spec.consts_count, spec.consts);
    marshal_tuple(out, spec.names_count, spec.names);
    marshal_localsplus(out);
    marshal_string(out, spec.filename);
    marshal_string(out, spec.name);
    out.extend_from_slice(spec.qualname);
    marshal_word(out, spec.firstlineno);
    marshal_bytes(out, &[]);
    marshal_bytes(out, &[]);
}

/// Builds a synthetic module holding one nested function, as `marshal` v4.
fn pyc_fixture() -> Vec<u8> {
    let mut helper = Vec::new();
    let mut helper_consts = Vec::new();
    marshal_small_int(&mut helper_consts, 42);
    let mut helper_qualname = Vec::new();
    marshal_ref(&mut helper_qualname, 3);
    marshal_code(
        &mut helper,
        &CodeSpec {
            stacksize: 1,
            flags: 65,
            code: &[0x97, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x53, 0x00],
            consts_count: 1,
            consts: &helper_consts,
            names_count: 0,
            names: &[],
            filename: "fixture.py",
            name: "helper",
            qualname: &helper_qualname,
            firstlineno: 2,
        },
    );
    let mut module = Vec::new();
    let mut module_consts = Vec::new();
    marshal_none(&mut module_consts);
    module_consts.extend_from_slice(&helper);
    let mut module_names = Vec::new();
    marshal_string(&mut module_names, "helper");
    let mut module_qualname = Vec::new();
    marshal_string(&mut module_qualname, "<module>");
    marshal_code(
        &mut module,
        &CodeSpec {
            stacksize: 2,
            flags: 64,
            code: &[0x97, 0x00, 0x64, 0x01, 0x84, 0x00, 0x5A, 0x00, 0x64, 0x00, 0x53, 0x00],
            consts_count: 2,
            consts: &module_consts,
            names_count: 1,
            names: &module_names,
            filename: "fixture.py",
            name: "<module>",
            qualname: &module_qualname,
            firstlineno: 1,
        },
    );
    let mut out = Vec::new();
    out.extend_from_slice(&module);
    out
}

#[test]
fn pyc_disassembles_a_synthetic_marshal_graph() {
    let view = BinaryView::from_bytes("pyc-graph", pyc_fixture());
    let report = view.pyc(&PycOptions::default()).expect("decode marshal");

    assert_eq!(report.source_format, "marshal");
    assert_eq!(report.marshal_version, None);
    assert_eq!(report.code_count, 2);
    assert_eq!(report.instruction_count, 9);
    assert!(!report.truncated);

    let helper = &report.codes[0];
    assert_eq!(helper.qualname, "helper", "the qualname resolves through the string ref");
    assert_eq!(helper.flags_text, "OPTIMIZED, NOFREE");
    assert_eq!(helper.consts[0].kind, "int");
    assert_eq!(helper.consts[0].repr, "42");
    assert_eq!(helper.instructions[0].name, "RESUME");
    assert_eq!(helper.instructions[0].caches, 4, "the zero opcode slots attach to RESUME");
    assert_eq!(helper.instructions[1].name, "LOAD_CONST");
    assert_eq!(helper.instructions[1].resolved.as_deref(), Some("42"));

    let module = &report.codes[1];
    assert_eq!(module.qualname, "<module>");
    assert_eq!(module.flags_text, "NOFREE");
    assert_eq!(module.names, vec!["helper".to_string()]);
    assert_eq!(module.consts[1].kind, "code");
    assert_eq!(module.consts[1].code_index, Some(0));
    assert_eq!(module.consts[1].repr, "<code helper>");
    assert_eq!(module.instructions[1].name, "LOAD_CONST");
    assert_eq!(module.instructions[1].resolved.as_deref(), Some("<code helper>"));
    assert_eq!(module.instructions[3].name, "STORE_NAME");
    assert_eq!(module.instructions[3].resolved.as_deref(), Some("helper"));
    assert_eq!(module.instructions[5].name, "RETURN_VALUE");
    assert_eq!(module.instructions[5].arg, None);
}

#[test]
fn pyc_reads_a_pyc_container_and_filters_by_qualname() {
    let mut bytes = vec![0xa7, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x64, 0, 0, 0];
    bytes.extend(pyc_fixture());
    let view = BinaryView::from_bytes("pyc-container", bytes);

    let report = view.pyc(&PycOptions::default()).expect("decode pyc");
    assert_eq!(report.source_format, "pyc");
    assert_eq!(report.pyc_magic, Some(0x0a0d_0da7));
    assert_eq!(report.python.as_deref(), Some("CPython 3.11"));
    assert_eq!(report.code_count, 2);

    let filtered = view.pyc(&PycOptions { code: Some("helper".into()), ..PycOptions::default() }).expect("filter");
    assert_eq!(filtered.codes.len(), 1);
    assert_eq!(filtered.codes[0].qualname, "helper");
    assert_eq!(filtered.code_count, 2, "the count stays the decoded total");

    let missing = view.pyc(&PycOptions { code: Some("absent".into()), ..PycOptions::default() }).unwrap_err();
    assert_eq!(missing.code(), "binary/parse");

    let forced = view.pyc(&PycOptions { format: PycFormat::Marshal, ..PycOptions::default() });
    assert!(forced.is_err(), "the pyc header is not a marshal stream");
}

/// A real CPython 3.12 container, compiled by 3.12.10 from a generic loop;
/// the expectations below mirror `python -m dis` instruction for instruction.
const GOLDEN_312_PYC: [u8; 421] = [
    0xcb, 0x0d, 0x0d, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc4, 0x00, 0x00, 0x00, 0xe3, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf3, 0x0a, 0x00,
    0x00, 0x00, 0x97, 0x00, 0x64, 0x00, 0x84, 0x00, 0x5a, 0x00, 0x79, 0x01, 0x29, 0x02, 0x63, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xf3, 0x6a, 0x00, 0x00, 0x00,
    0x97, 0x00, 0x64, 0x01, 0x7d, 0x02, 0x7c, 0x00, 0x44, 0x00, 0x5d, 0x1b, 0x00, 0x00, 0x7d, 0x03, 0x7c, 0x03, 0x80, 0x01,
    0x8c, 0x06, 0x7c, 0x03, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x76, 0x01, 0x73, 0x01, 0x8c, 0x0f,
    0x7c, 0x02, 0x02, 0x00, 0x7c, 0x01, 0x7c, 0x03, 0x64, 0x02, 0xac, 0x03, 0xab, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x7a, 0x0d, 0x00, 0x00, 0x7d, 0x02, 0x8c, 0x1d, 0x04, 0x00, 0x7c, 0x02, 0x64, 0x01, 0x6b, 0x44, 0x00, 0x00, 0x72, 0x0b,
    0x7c, 0x02, 0x64, 0x04, 0x7a, 0x17, 0x00, 0x00, 0x7d, 0x02, 0x7c, 0x02, 0x64, 0x01, 0x6b, 0x44, 0x00, 0x00, 0x72, 0x01,
    0x8c, 0x0b, 0x7c, 0x02, 0x53, 0x00, 0x29, 0x05, 0x4e, 0xe9, 0x00, 0x00, 0x00, 0x00, 0x54, 0x29, 0x01, 0xda, 0x04, 0x66,
    0x6c, 0x61, 0x67, 0xe9, 0x01, 0x00, 0x00, 0x00, 0x29, 0x01, 0xda, 0x04, 0x73, 0x65, 0x65, 0x6e, 0x29, 0x04, 0xda, 0x05,
    0x69, 0x74, 0x65, 0x6d, 0x73, 0xda, 0x03, 0x6b, 0x65, 0x79, 0xda, 0x05, 0x74, 0x6f, 0x74, 0x61, 0x6c, 0xda, 0x01, 0x69,
    0x73, 0x04, 0x00, 0x00, 0x00, 0x20, 0x20, 0x20, 0x20, 0xfa, 0x09, 0x67, 0x6f, 0x6c, 0x64, 0x65, 0x6e, 0x2e, 0x70, 0x79,
    0xda, 0x04, 0x6c, 0x6f, 0x6f, 0x70, 0x72, 0x0c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x73, 0x4d, 0x00, 0x00, 0x00,
    0x80, 0x00, 0xd8, 0x0c, 0x0d, 0x80, 0x45, 0xdb, 0x0d, 0x12, 0x88, 0x01, 0xd8, 0x0b, 0x0c, 0x89, 0x3d, 0x98, 0x51, 0xa4,
    0x64, 0x9a, 0x5d, 0xd8, 0x0c, 0x11, 0x91, 0x53, 0x98, 0x11, 0xa0, 0x14, 0xd4, 0x15, 0x26, 0xd1, 0x0c, 0x26, 0x89, 0x45,
    0xf0, 0x05, 0x00, 0x0e, 0x13, 0xf0, 0x06, 0x00, 0x0b, 0x10, 0x90, 0x21, 0x8a, 0x29, 0xd8, 0x08, 0x0d, 0x90, 0x11, 0x89,
    0x0a, 0x88, 0x05, 0xf0, 0x03, 0x00, 0x0b, 0x10, 0x90, 0x21, 0x8b, 0x29, 0xe0, 0x0b, 0x10, 0x80, 0x4c, 0xf3, 0x00, 0x00,
    0x00, 0x00, 0x4e, 0x29, 0x01, 0x72, 0x0c, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x72, 0x0d, 0x00, 0x00, 0x00, 0x72, 0x0b, 0x00,
    0x00, 0x00, 0xda, 0x08, 0x3c, 0x6d, 0x6f, 0x64, 0x75, 0x6c, 0x65, 0x3e, 0x72, 0x0f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x73, 0x0a, 0x00, 0x00, 0x00, 0xf0, 0x03, 0x01, 0x01, 0x01, 0xf3, 0x02, 0x07, 0x01, 0x11, 0x72, 0x0d, 0x00, 0x00,
    0x00,
];

#[test]
fn pyc_decodes_a_real_3_12_container_like_dis() {
    let view = BinaryView::from_bytes("golden-pyc", GOLDEN_312_PYC.to_vec());
    let report = view.pyc(&PycOptions::default()).expect("decode golden 3.12 pyc");
    assert_eq!(report.python.as_deref(), Some("CPython 3.12"));
    assert_eq!(report.opcode_table, "3.12");
    assert_eq!(report.code_count, 2);
    assert_eq!(report.instruction_count, 46);

    // Nested code objects are flattened before their parent, so `loop` is
    // index 0 and the module wrapper is index 1.
    let module = &report.codes[1];
    assert_eq!(module.qualname, "<module>");
    // RETURN_CONST is 3.12-only: the 3.11 table would name opcode 121 UNKNOWN.
    assert_eq!(module.instructions[4].name, "RETURN_CONST");
    assert_eq!(module.instructions[4].resolved.as_deref(), Some("None"));

    let function = report.codes.iter().find(|code| code.qualname == "loop").expect("loop code object");
    let at = |offset: u32| {
        function
            .instructions
            .iter()
            .find(|instruction| instruction.offset == offset)
            .unwrap_or_else(|| panic!("no instruction at {offset}"))
    };
    // FOR_ITER carries one inline cache slot; 3.12 counts it into the target.
    assert_eq!(at(10).name, "FOR_ITER");
    assert_eq!(at(10).resolved.as_deref(), Some("to 68"));
    assert_eq!(at(10).caches, 1);
    assert_eq!(at(18).name, "POP_JUMP_IF_NOT_NONE");
    assert_eq!(at(18).resolved.as_deref(), Some("to 22"));
    assert_eq!(at(20).resolved.as_deref(), Some("to 10"));
    assert_eq!(at(24).name, "LOAD_GLOBAL");
    assert_eq!(at(24).resolved.as_deref(), Some("seen"));
    assert_eq!(at(34).name, "CONTAINS_OP");
    assert_eq!(at(34).resolved.as_deref(), Some("not in"));
    assert_eq!(at(50).name, "KW_NAMES");
    assert_eq!(at(50).resolved.as_deref(), Some("(\"flag\")"));
    assert_eq!(at(52).name, "CALL");
    assert_eq!(at(60).name, "BINARY_OP");
    assert_eq!(at(60).resolved.as_deref(), Some("+="));
    // END_FOR is 3.12-only: opcode 4 was END_ASYNC_FOR's neighbour, unused in 3.11.
    assert_eq!(at(68).name, "END_FOR");
    // COMPARE_OP moved to the high nibble of the argument in 3.12.
    assert_eq!(at(74).name, "COMPARE_OP");
    assert_eq!(at(74).arg, Some(68));
    assert_eq!(at(74).resolved.as_deref(), Some(">"));
    assert_eq!(at(84).resolved.as_deref(), Some("-="));
    assert_eq!(at(104).name, "RETURN_VALUE");
}

#[test]
fn pyc_selects_the_opcode_table_by_magic() {
    // Opcode 173 is POP_JUMP_BACKWARD_IF_NOT_NONE in 3.11 and CALL_INTRINSIC_1
    // in 3.12; the same stream under the two magics must name differently.
    let mut consts = Vec::new();
    marshal_none(&mut consts);
    let mut qualname = Vec::new();
    marshal_string(&mut qualname, "<module>");
    let mut code = Vec::new();
    marshal_code(
        &mut code,
        &CodeSpec {
            stacksize: 1,
            flags: 64,
            code: &[0xad, 0x01, 0x53, 0x00],
            consts_count: 1,
            consts: &consts,
            names_count: 0,
            names: &[],
            filename: "fixture.py",
            name: "<module>",
            qualname: &qualname,
            firstlineno: 1,
        },
    );

    for (magic_low, table, name) in [(0x0da7u32, "3.11", "POP_JUMP_BACKWARD_IF_NOT_NONE"), (0x0dcb, "3.12", "CALL_INTRINSIC_1")]
    {
        let mut bytes = vec![magic_low as u8, (magic_low >> 8) as u8, 0x0d, 0x0a];
        bytes.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend(&code);
        let view = BinaryView::from_bytes("pyc-magic-table", bytes);
        let report = view.pyc(&PycOptions::default()).expect("decode");
        assert_eq!(report.opcode_table, table);
        assert_eq!(report.codes[0].instructions[0].name, name);
    }
}

#[test]
fn pyc_marshal_streams_use_the_pinned_or_default_table() {
    let mut consts = Vec::new();
    marshal_none(&mut consts);
    let mut qualname = Vec::new();
    marshal_string(&mut qualname, "<module>");
    let mut stream = vec![4u8];
    marshal_code(
        &mut stream,
        &CodeSpec {
            stacksize: 1,
            flags: 64,
            code: &[0xad, 0x01, 0x53, 0x00],
            consts_count: 1,
            consts: &consts,
            names_count: 0,
            names: &[],
            filename: "fixture.py",
            name: "<module>",
            qualname: &qualname,
            firstlineno: 1,
        },
    );
    let view = BinaryView::from_bytes("pyc-marshal-table", stream);

    let default = view.pyc(&PycOptions { format: PycFormat::Marshal, ..PycOptions::default() }).expect("decode");
    assert_eq!(default.opcode_table, "3.12");
    assert_eq!(default.python, None);
    assert_eq!(default.codes[0].instructions[0].name, "CALL_INTRINSIC_1");
    assert_eq!(default.codes[0].instructions[0].resolved.as_deref(), Some("INTRINSIC_PRINT"));

    let pinned =
        view.pyc(&PycOptions { format: PycFormat::Marshal, python: Some(311), ..PycOptions::default() }).expect("pin 3.11");
    assert_eq!(pinned.opcode_table, "3.11");
    assert_eq!(pinned.codes[0].instructions[0].name, "POP_JUMP_BACKWARD_IF_NOT_NONE");

    let bad = view.pyc(&PycOptions { format: PycFormat::Marshal, python: Some(310), ..PycOptions::default() });
    let error = bad.unwrap_err();
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("3.10"), "the message names the version: {}", error.message());
}

#[test]
fn pyc_jump_targets_only_count_caches_from_3_12_on() {
    // FOR_ITER argument 2 followed by one cache slot: 3.11 reports the target
    // past the instruction only, 3.12 also skips the cache.
    let mut consts = Vec::new();
    marshal_none(&mut consts);
    let mut qualname = Vec::new();
    marshal_string(&mut qualname, "<module>");
    let mut stream = vec![4u8];
    marshal_code(
        &mut stream,
        &CodeSpec {
            stacksize: 1,
            flags: 64,
            code: &[0x5d, 0x02, 0x00, 0x01, 0x53, 0x00],
            consts_count: 1,
            consts: &consts,
            names_count: 0,
            names: &[],
            filename: "fixture.py",
            name: "<module>",
            qualname: &qualname,
            firstlineno: 1,
        },
    );
    let view = BinaryView::from_bytes("pyc-jump-cache", stream);

    let old =
        view.pyc(&PycOptions { format: PycFormat::Marshal, python: Some(311), ..PycOptions::default() }).expect("pin 3.11");
    assert_eq!(old.codes[0].instructions[0].resolved.as_deref(), Some("to 6"));

    let new = view.pyc(&PycOptions { format: PycFormat::Marshal, ..PycOptions::default() }).expect("default 3.12");
    assert_eq!(new.codes[0].instructions[0].resolved.as_deref(), Some("to 8"));
}

#[test]
fn pyc_rejects_a_container_with_an_unknown_magic() {
    let mut bytes = vec![0x12, 0x34, 0x0d, 0x0a];
    bytes.extend([0; 12]);
    bytes.extend(pyc_fixture());
    let view = BinaryView::from_bytes("pyc-unknown-magic", bytes);
    let error = view.pyc(&PycOptions::default()).unwrap_err();
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("unknown pyc magic"), "got {}", error.message());
}

#[test]
fn sniff_accepts_every_assigned_pyc_magic() {
    // Every assigned CPython magic is odd, so the signature must not depend on parity.
    for magic in [3413u16, 3425, 3439, 3495, 3531, 3571] {
        let header = [magic as u8, (magic >> 8) as u8, 0x0d, 0x0a, 0, 0, 0, 0];
        assert!(sniff_pyc(&header), "magic {magic} must sniff as bytecode");
    }
    assert!(sniff_pyc(&[0xE3, 0, 0, 0, 0]), "a raw code object sniffs as bytecode");
    assert!(sniff_pyc(&[4, 0, 0, 0, 0]), "a marshal version prefix sniffs as bytecode");
    assert!(!sniff_pyc(b"MZ\x90\x00\x03\x00\x00\x00"), "a PE header is not bytecode");
    assert!(!sniff_pyc(b"\x7fELF\x02\x01\x01\x00"), "an ELF header is not bytecode");
    assert!(!sniff_pyc(&[0x01, 0x01, 0x0d, 0x0a, 0, 0, 0, 0]), "a magic outside the assigned range is not bytecode");
}

#[test]
fn pyc_rejects_a_non_marshal_input() {
    let view = BinaryView::from_bytes("pyc-bad", pe_bytes());
    let error = view.pyc(&PycOptions::default()).unwrap_err();
    assert_eq!(error.code(), "binary/parse");
}

#[test]
fn pyc_options_use_documented_defaults() {
    let defaults: PycOptions = serde_json::from_str("{}").expect("empty wire options");
    assert_eq!(defaults.format, PycFormat::Auto);
    assert_eq!(defaults.code_limit, 1024);
    assert_eq!(defaults.instruction_limit, 65_536);

    let view = BinaryView::from_bytes("pyc-wire", pyc_fixture());
    let report = view.pyc(&defaults).expect("wire decode");
    let value = serde_json::to_value(&report).expect("serialize report");
    assert_eq!(value["source_format"], "marshal");
    assert_eq!(value["code_count"], 2);
    assert_eq!(value["codes"][0]["qualname"], "helper");
    assert_eq!(value["codes"][0]["instructions"][0]["caches"], 4);
    assert_eq!(value["codes"][0]["consts"][0]["repr"], "42");
}

#[test]
fn probe_identifies_head_and_embedded_magics() {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&[0u8; 16]);
    bytes.extend_from_slice(b"PK\x03\x04");
    bytes.extend_from_slice(&[0u8; 8]);
    let view = BinaryView::from_bytes("challenge.png", bytes);

    let report = view.probe(&ProbeOptions::default()).expect("probe");
    assert_eq!(report.findings[0].format, "png");
    assert_eq!(report.findings[0].offset, 0);
    assert!(report.findings.iter().any(|finding| finding.format == "zip" && finding.offset == 24));
}

#[test]
fn probe_reports_a_zip_tail_record() {
    let mut bytes = vec![0u8; 32];
    bytes.extend_from_slice(b"PK\x05\x06");
    bytes.extend_from_slice(&[0u8; 18]);
    let view = BinaryView::from_bytes("appended.bin", bytes);

    let report = view.probe(&ProbeOptions::default()).expect("probe");
    assert!(report.findings.iter().any(|finding| finding.format == "zip" && finding.offset == 32));
}

#[test]
fn gadgets_find_pop_ret_and_syscall_in_code() {
    let view = BinaryView::from_bytes("gadget.exe", pe_code_bytes(&[0x5f, 0xc3, 0x0f, 0x05, 0xc3]));
    let report = view.gadgets(&GadgetOptions::default()).expect("gadgets");

    assert!(report.hits.iter().any(|hit| hit.kind == "pop-ret" && hit.text == "pop rdi; ret"));
    assert!(report.hits.iter().any(|hit| hit.kind == "syscall" && hit.offset == 0x202));
    assert!(!report.hits.iter().any(|hit| hit.kind == "ret" && hit.offset == 0x201));
}

#[test]
fn packer_identifies_a_upx_marker() {
    let view = BinaryView::from_bytes("packed.bin", b"MZ....UPX!....".to_vec());
    let report = view.packer(&PackerOptions::default()).expect("packer");

    assert!(report.packed);
    assert!(report.matches.iter().any(|matched| matched.packer == "upx"));
}

#[test]
fn png_reports_text_chunks_and_trailing_data() {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8; 4], data: &[u8]| {
        bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
        bytes.extend_from_slice(kind);
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(&[0u8; 4]);
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.extend_from_slice(&3u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"tEXt", b"Comment\0flag{png}");
    chunk(b"IEND", &[]);
    bytes.extend_from_slice(b"TAIL");

    let view = BinaryView::from_bytes("challenge.png", bytes);
    let report = view.png(&PngOptions::default()).expect("png");

    assert_eq!(report.width, Some(2));
    assert_eq!(report.height, Some(3));
    assert_eq!(report.chunk_count, 3);
    assert!(report.complete);
    assert_eq!(report.chunks[1].keyword.as_deref(), Some("Comment"));
    assert_eq!(report.chunks[1].text.as_deref(), Some("flag{png}"));
    assert_eq!(report.trailing_bytes, 4);
}

#[test]
fn png_verifies_the_chunk_crc() {
    // `IEND` with an empty payload has the fixed CRC-32 `0xae426082`.
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(b"IEND");
    bytes.extend_from_slice(&0xae42_6082u32.to_be_bytes());

    let report = BinaryView::from_bytes("valid.png", bytes).png(&PngOptions::default()).expect("png");
    assert_eq!(report.chunk_count, 1);
    assert_eq!(report.crc_mismatches, 0);
    assert!(report.chunks[0].crc_ok);
    assert!(report.complete);
}

#[test]
fn png_reports_a_crc_mismatch_as_a_fact() {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(b"IEND");
    bytes.extend_from_slice(&0u32.to_be_bytes());

    let report = BinaryView::from_bytes("bad-crc.png", bytes).png(&PngOptions::default()).expect("png");
    assert_eq!(report.crc_mismatches, 1);
    assert!(!report.chunks[0].crc_ok);
    assert!(report.complete, "a CRC mismatch is a fact, not a walk failure");
}

#[test]
fn png_rejects_a_chunk_whose_length_runs_past_the_end() {
    // The `IHDR` header declares 13 payload bytes but only 5 are present.
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&13u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&[0, 0, 0, 2, 0]);

    let error = BinaryView::from_bytes("truncated.png", bytes)
        .png(&PngOptions::default())
        .expect_err("a chunk length past the end must fail the walk");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("past the end of the file"), "got {}", error.message());
}

#[test]
fn png_reports_trailing_garbage_after_iend_as_an_integrity_fact() {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(b"IEND");
    bytes.extend_from_slice(&0xae42_6082u32.to_be_bytes());
    bytes.extend_from_slice(b"TAIL");

    let report = BinaryView::from_bytes("trailing.png", bytes).png(&PngOptions::default()).expect("png");
    assert!(report.complete);
    assert_eq!(report.trailing_offset, Some(20));
    assert_eq!(report.trailing_bytes, 4);
    assert_eq!(report.crc_mismatches, 0);
}

#[test]
fn png_rejects_a_ztxt_payload_that_does_not_inflate() {
    // A valid keyword and method byte followed by an illegal zlib payload.
    let mut data = b"Comment\0".to_vec();
    data.push(0);
    data.extend_from_slice(&[0x78, 0x9c, 0xff, 0xff]);

    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
    bytes.extend_from_slice(b"zTXt");
    bytes.extend_from_slice(&data);
    bytes.extend_from_slice(&[0u8; 4]);

    let error = BinaryView::from_bytes("bad-ztxt.png", bytes)
        .png(&PngOptions::default())
        .expect_err("a broken zTXt payload must not be skipped");
    assert_eq!(error.code(), "binary/parse");
    assert!(error.message().contains("not a complete zlib stream"), "got {}", error.message());
}

#[test]
fn pcap_summarizes_protocols_and_endpoints() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 8]);
    bytes.extend_from_slice(&65535u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());

    let mut packet = vec![0u8; 14];
    packet[12] = 0x08;
    packet[13] = 0x00;
    packet.extend_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    packet.extend_from_slice(&53u16.to_be_bytes());
    packet.extend_from_slice(&1234u16.to_be_bytes());
    packet.extend_from_slice(&8u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());

    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&500_000u32.to_le_bytes());
    bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&packet);

    let view = BinaryView::from_bytes("capture.pcap", bytes);
    let report = view.pcap(&PcapOptions::default()).expect("pcap");

    assert_eq!(report.packet_count, 1);
    assert_eq!(report.link_name, "ethernet");
    assert_eq!(report.first_timestamp, Some(1.5));
    assert!(report.protocols.iter().any(|entry| entry.name == "udp" && entry.packets == 1));
    assert!(report.endpoints.iter().any(|entry| entry.address == "10.0.0.1:53"));
    assert!(report.endpoints.iter().any(|entry| entry.address == "10.0.0.2:1234"));
}

#[test]
fn wifi_decodes_a_radiotap_beacon() {
    // radiotap: version 0, no present fields, eight-byte header.
    let radiotap: [u8; 8] = [0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
    let bssid = [0x02u8, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x80, 0x00]); // frame control: beacon
    frame.extend_from_slice(&[0x00, 0x00]); // duration
    frame.extend_from_slice(&[0xffu8; 6]); // addr1: broadcast
    frame.extend_from_slice(&bssid); // addr2: transmitter
    frame.extend_from_slice(&bssid); // addr3: BSSID
    frame.extend_from_slice(&[0x00, 0x00]); // sequence control
    frame.extend_from_slice(&[0u8; 8]); // timestamp
    frame.extend_from_slice(&[0x64, 0x00]); // beacon interval
    frame.extend_from_slice(&[0x11, 0x00]); // capability (privacy set)
    frame.extend_from_slice(&[0x00, 0x04, b'T', b'E', b'S', b'T']); // SSID
    frame.extend_from_slice(&[0x30, 0x02, 0x01, 0x00]); // RSN element
    frame.extend_from_slice(&[0x03, 0x01, 0x06]); // DS parameter: channel 6

    let mut packet = Vec::new();
    packet.extend_from_slice(&radiotap);
    packet.extend_from_slice(&frame);

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // little-endian, microseconds
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 8]); // thiszone + sigfigs
    bytes.extend_from_slice(&65535u32.to_le_bytes());
    bytes.extend_from_slice(&127u32.to_le_bytes()); // link type: radiotap
    bytes.extend_from_slice(&1u32.to_le_bytes()); // timestamp seconds
    bytes.extend_from_slice(&0u32.to_le_bytes()); // timestamp fraction
    bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&packet);

    let view = BinaryView::from_bytes("beacon.pcap", bytes);
    let report = view.wifi(&WifiOptions::default()).expect("wifi");

    assert_eq!(report.format, "pcap");
    assert_eq!(report.link, "radiotap");
    assert_eq!(report.frames, 1);
    assert!(!report.capture.live);
    assert!(report.frame_types.iter().any(|entry| entry.label == "beacon" && entry.count == 1));
    let ssid = report.ssids.iter().find(|entry| entry.ssid == "TEST").expect("ssid");
    assert_eq!(ssid.bssid, "02:11:22:33:44:55");
    assert_eq!(ssid.channel, Some(6));
    assert!(ssid.security.contains("WPA2"));
}

#[test]
fn wifi_rejects_a_non_80211_link() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 8]);
    bytes.extend_from_slice(&65535u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes()); // link type: ethernet

    let view = BinaryView::from_bytes("wired.pcap", bytes);
    assert!(view.wifi(&WifiOptions::default()).is_err());
}

/// Synthetic handshake values computed independently from SSID `OpenCTF-TEST`
/// and passphrase `testpass123`; no customer material is involved.
const HANDSHAKE_SSID: &str = "OpenCTF-TEST";
const HANDSHAKE_MIC: [u8; 16] =
    [0x9f, 0x86, 0x04, 0x74, 0x6e, 0xe2, 0xc5, 0x1d, 0x53, 0x7a, 0xb1, 0x54, 0x38, 0x86, 0x3e, 0x04];

fn eapol_key(nonce: &[u8; 32], key_info: u16, mic: &[u8; 16]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(2u8); // descriptor: RSN
    body.extend_from_slice(&key_info.to_be_bytes());
    body.extend_from_slice(&16u16.to_be_bytes());
    body.extend_from_slice(&1u64.to_be_bytes());
    body.extend_from_slice(nonce);
    body.extend_from_slice(&[0u8; 16]);
    body.extend_from_slice(&[0u8; 8]);
    body.extend_from_slice(&[0u8; 8]);
    body.extend_from_slice(mic);
    body.extend_from_slice(&0u16.to_be_bytes());
    let mut frame = Vec::new();
    frame.extend_from_slice(&[2u8, 3]);
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn ethernet_frame(dst: &[u8; 6], src: &[u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(dst);
    frame.extend_from_slice(src);
    frame.extend_from_slice(&0x888eu16.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn data_frame(control: u16, addr1: &[u8; 6], addr2: &[u8; 6], addr3: &[u8; 6], payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&control.to_le_bytes());
    frame.extend_from_slice(&[0u8, 0u8]);
    frame.extend_from_slice(addr1);
    frame.extend_from_slice(addr2);
    frame.extend_from_slice(addr3);
    frame.extend_from_slice(&[0u8, 0u8]);
    frame.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&0x888eu16.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn beacon_frame(bssid: &[u8; 6], ssid: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x80, 0x00]);
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[0xffu8; 6]);
    frame.extend_from_slice(bssid);
    frame.extend_from_slice(bssid);
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[0u8; 8]);
    frame.extend_from_slice(&[0x64, 0x00]);
    frame.extend_from_slice(&[0x11, 0x00]);
    frame.push(0);
    frame.push(ssid.len() as u8);
    frame.extend_from_slice(ssid);
    frame.extend_from_slice(&[0x30, 0x02, 0x01, 0x00]);
    frame
}

fn pcap_capture(link_type: u32, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 8]);
    bytes.extend_from_slice(&65535u32.to_le_bytes());
    bytes.extend_from_slice(&link_type.to_le_bytes());
    for (index, frame) in frames.iter().enumerate() {
        bytes.extend_from_slice(&((index as u32) + 1).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(frame);
    }
    bytes
}

#[test]
fn wifi_handshake_verifies_a_synthetic_ethernet_handshake() {
    let ap = [0x02u8, 0x00, 0x00, 0x00, 0x00, 0x01];
    let station = [0x02u8, 0x00, 0x00, 0x00, 0x00, 0x02];
    let anonce: [u8; 32] = std::array::from_fn(|index| (index + 1) as u8);
    let snonce: [u8; 32] = std::array::from_fn(|index| (index + 33) as u8);
    let m1 = eapol_key(&anonce, 0x008a, &[0u8; 16]);
    let m2 = eapol_key(&snonce, 0x010a, &HANDSHAKE_MIC);
    let bytes = pcap_capture(1, &[ethernet_frame(&station, &ap, &m1), ethernet_frame(&ap, &station, &m2)]);

    let view = BinaryView::from_bytes("handshake.pcap", bytes);
    let options = EapolOptions {
        ssid: Some(HANDSHAKE_SSID.to_string()),
        passphrases: vec!["wrong".to_string(), "testpass123".to_string()],
        ..EapolOptions::default()
    };
    let report = view.wifi_handshake(&options).expect("handshake");

    assert_eq!(report.format, "pcap");
    assert_eq!(report.link, "ethernet");
    assert_eq!(report.frames, 2);
    assert_eq!(report.eapol_frames, 2);
    assert_eq!(report.handshakes.len(), 1);
    let handshake = &report.handshakes[0];
    assert_eq!(handshake.bssid, "02:00:00:00:00:01");
    assert_eq!(handshake.station, "02:00:00:00:00:02");
    assert_eq!(handshake.ssid.as_deref(), Some(HANDSHAKE_SSID));
    assert!(handshake.complete);
    assert!(handshake.mic_verified);
    assert_eq!(handshake.passphrase.as_deref(), Some("testpass123"));
    assert_eq!(handshake.checked, 2);
    assert_eq!(report.passphrases_checked, 2);
}

#[test]
fn wifi_handshake_leaves_a_wrong_passphrase_unverified() {
    let ap = [0x02u8, 0x00, 0x00, 0x00, 0x00, 0x01];
    let station = [0x02u8, 0x00, 0x00, 0x00, 0x00, 0x02];
    let anonce: [u8; 32] = std::array::from_fn(|index| (index + 1) as u8);
    let snonce: [u8; 32] = std::array::from_fn(|index| (index + 33) as u8);
    let m1 = eapol_key(&anonce, 0x008a, &[0u8; 16]);
    let m2 = eapol_key(&snonce, 0x010a, &HANDSHAKE_MIC);
    let bytes = pcap_capture(1, &[ethernet_frame(&station, &ap, &m1), ethernet_frame(&ap, &station, &m2)]);

    let view = BinaryView::from_bytes("handshake.pcap", bytes);
    let options = EapolOptions {
        ssid: Some(HANDSHAKE_SSID.to_string()),
        passphrases: vec!["admin".to_string()],
        ..EapolOptions::default()
    };
    let report = view.wifi_handshake(&options).expect("handshake");
    let handshake = &report.handshakes[0];
    assert!(handshake.complete);
    assert!(!handshake.mic_verified);
    assert!(handshake.passphrase.is_none());
    assert_eq!(handshake.checked, 1);
}

#[test]
fn wifi_handshake_reads_radiotap_and_infers_the_ssid() {
    let ap = [0x02u8, 0x00, 0x00, 0x00, 0x00, 0x01];
    let station = [0x02u8, 0x00, 0x00, 0x00, 0x00, 0x02];
    let anonce: [u8; 32] = std::array::from_fn(|index| (index + 1) as u8);
    let snonce: [u8; 32] = std::array::from_fn(|index| (index + 33) as u8);
    let m1 = eapol_key(&anonce, 0x008a, &[0u8; 16]);
    let m2 = eapol_key(&snonce, 0x010a, &HANDSHAKE_MIC);
    let radiotap: [u8; 8] = [0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
    let mut frames = Vec::new();
    for frame in [
        beacon_frame(&ap, HANDSHAKE_SSID.as_bytes()),
        data_frame(0x0208, &station, &ap, &ap, &m1),
        data_frame(0x0108, &ap, &station, &station, &m2),
    ] {
        let mut packet = Vec::new();
        packet.extend_from_slice(&radiotap);
        packet.extend_from_slice(&frame);
        frames.push(packet);
    }

    let view = BinaryView::from_bytes("handshake.pcap", pcap_capture(127, &frames));
    let report = view.wifi_handshake(&EapolOptions::default()).expect("handshake");
    let handshake = report.handshakes.first().expect("handshake");
    assert_eq!(report.link, "radiotap");
    assert_eq!(handshake.ssid.as_deref(), Some(HANDSHAKE_SSID));
    assert!(handshake.complete);
    assert!(!handshake.mic_verified);
    assert_eq!(handshake.checked, 0);
}

#[test]
fn opcode_tables_are_sorted_and_unique() {
    assert_eq!(pyc_opcodes::SUPPORTED_VERSIONS, [311, 312, 313]);
    for version in pyc_opcodes::SUPPORTED_VERSIONS {
        let table = pyc_opcodes::table_for(version).expect("opcode table");
        assert!(!table.is_empty(), "{version} is empty");
        for pair in table.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{version} is not sorted at {}", pair[0].0);
            assert!(!pair[0].1.is_empty(), "{version} has an empty name");
        }
    }
}

#[test]
fn every_opcode_table_names_cache_and_resume() {
    for version in pyc_opcodes::SUPPORTED_VERSIONS {
        let table = pyc_opcodes::table_for(version).expect("opcode table");
        assert_eq!(table[0], (0, "CACHE"));
        assert!(table.iter().any(|(_, name)| *name == "RESUME"));
        assert!(table.iter().any(|(_, name)| *name == "LOAD_CONST"));
    }
}

fn pcap_error(bytes: Vec<u8>) -> CtfError {
    BinaryView::from_bytes("capture.pcap", bytes).pcap(&PcapOptions::default()).expect_err("pcap must fail")
}

fn wifi_error(bytes: Vec<u8>) -> CtfError {
    BinaryView::from_bytes("capture.pcap", bytes).wifi(&WifiOptions::default()).expect_err("wifi must fail")
}

#[test]
fn pcap_failure_matrix_keeps_stable_codes_and_messages() {
    let short = pcap_error(Vec::new());
    assert_eq!(short.code(), "binary/parse");
    assert_eq!(short.message(), "the range is too short to hold a pcap header");

    // Twenty-three bytes are one short of the 24-byte global header.
    let boundary = pcap_error(vec![0u8; 23]);
    assert_eq!(boundary.code(), "binary/parse");
    assert_eq!(boundary.message(), "the range is too short to hold a pcap header");

    let unknown = pcap_error(vec![0u8; 24]);
    assert_eq!(unknown.code(), "binary/parse");
    assert_eq!(unknown.message(), "the range does not start with a pcap magic");

    let mut pcapng = vec![0x0a, 0x0d, 0x0d, 0x0a];
    pcapng.resize(24, 0);
    let rejected = pcap_error(pcapng);
    assert_eq!(rejected.code(), "binary/parse");
    assert_eq!(rejected.message(), "pcapng sections are not decoded; only classic pcap is supported");

    let view = BinaryView::from_bytes("capture.pcap", pcap_capture(1, &[]));
    let outside = view.pcap(&PcapOptions { offset: Some(4096), ..PcapOptions::default() }).expect_err("offset");
    assert_eq!(outside.code(), "binary/parse");
    assert_eq!(outside.message(), "the range is too short to hold a pcap header");
}

#[test]
fn pcap_reports_a_captured_length_above_the_cap_as_truncated() {
    let mut bytes = pcap_capture(1, &[]);
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0x0100_0001u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());

    let report = BinaryView::from_bytes("capture.pcap", bytes).pcap(&PcapOptions::default()).expect("pcap");
    assert_eq!(report.packet_count, 0);
    assert!(report.truncated);
    assert_eq!(report.version, "2.4");
    assert_eq!(report.snaplen, 65535);
    assert_eq!(report.link_type, 1);
}

#[test]
fn pcap_clamps_the_packet_limit_to_one() {
    let report = BinaryView::from_bytes("capture.pcap", pcap_capture(1, &[vec![], vec![]]))
        .pcap(&PcapOptions { limit: 0, ..PcapOptions::default() })
        .expect("pcap");
    assert_eq!(report.packet_count, 1);
    assert!(report.truncated);
}

#[test]
fn wifi_failure_matrix_keeps_stable_codes_and_messages() {
    let short = wifi_error(vec![0u8; 3]);
    assert_eq!(short.code(), "binary/parse");
    assert_eq!(short.message(), "the range is too short to hold a capture header");

    let unknown = wifi_error(vec![0u8; 12]);
    assert_eq!(unknown.code(), "binary/parse");
    assert_eq!(unknown.message(), "the range does not start with a pcap or pcapng header");

    // A section header whose byte-order magic is not the pcapng BOM.
    let mut broken_bom = vec![0x0a, 0x0d, 0x0d, 0x0a];
    broken_bom.resize(12, 0);
    let bom = wifi_error(broken_bom);
    assert_eq!(bom.code(), "binary/parse");
    assert_eq!(bom.message(), "the pcapng byte-order magic is unknown");

    let wired = wifi_error(pcap_capture(1, &[]));
    assert_eq!(wired.code(), "binary/parse");
    assert_eq!(wired.message(), "the capture link type is not 802.11; wifi expects radiotap (127) or raw 802.11 (105)");

    let view = BinaryView::from_bytes("capture.pcap", pcap_capture(127, &[]));
    let outside = view.wifi(&WifiOptions { offset: Some(4096), ..WifiOptions::default() }).expect_err("offset");
    assert_eq!(outside.code(), "binary/parse");
    assert_eq!(outside.message(), "the range is too short to hold a capture header");

    let handshake = BinaryView::from_bytes("capture.pcap", pcap_capture(0, &[]))
        .wifi_handshake(&EapolOptions::default())
        .expect_err("link");
    assert_eq!(handshake.code(), "binary/parse");
    assert_eq!(
        handshake.message(),
        "the capture link type is not Wi-Fi or Ethernet; wifi-handshake expects ethernet (1), 802.11 (105) or radiotap (127)"
    );
}

#[test]
fn wifi_reports_a_truncated_record_and_clamps_the_frame_limit() {
    let mut truncated = pcap_capture(127, &[]);
    truncated.extend_from_slice(&[0u8; 8]);
    let report = BinaryView::from_bytes("capture.pcap", truncated).wifi(&WifiOptions::default()).expect("wifi");
    assert_eq!(report.frames, 0);
    assert!(report.truncated);

    let radiotap = [0x00u8, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
    let bytes = pcap_capture(127, &[radiotap.to_vec(), radiotap.to_vec()]);
    let limited =
        BinaryView::from_bytes("capture.pcap", bytes).wifi(&WifiOptions { limit: 0, ..WifiOptions::default() }).expect("wifi");
    assert_eq!(limited.frames, 1);
    assert!(limited.truncated);
}

#[test]
fn pmk_matches_the_ieee_vector() {
    let mut pmk = [0u8; 32];
    boost_crypto::kdf::pbkdf2_hmac_sha1(b"password", b"IEEE", 4096, &mut pmk).expect("pbkdf2");
    assert_eq!(boost_crypto::encoding::hex_encode(&pmk), "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");
}
