use object::read::{ExportTarget, NameOrOrdinal};
use object::{Object, ObjectSymbol, SymbolKind};
use pdb::FallibleIterator;
use std::path::Path;
use undname::Flags;

pub struct SymbolResolver {
    entries: Vec<(u64, String)>,
    pub pdb_loaded: bool,
    pub symbol_count: usize,
}

impl SymbolResolver {
    pub fn build(file: &object::File<'_>, binary_path: &Path, explicit_pdb: Option<&Path>) -> Self {
        let mut entries: Vec<(u64, String)> = Vec::new();
        let base = file.relative_address_base();

        for sym in file.symbols().chain(file.dynamic_symbols()) {
            let addr = sym.address();
            if addr == 0 {
                continue;
            }
            if !matches!(sym.kind(), SymbolKind::Text | SymbolKind::Unknown) {
                continue;
            }
            if let Ok(name) = sym.name() {
                if !name.is_empty() {
                    entries.push((addr, name.to_string()));
                }
            }
        }

        if let Ok(exports) = file.exports() {
            for exp_res in exports {
                let Ok(exp) = exp_res else {
                    continue;
                };
                let raw = match exp.target() {
                    ExportTarget::Address { address: addr } => addr,
                    _ => continue,
                };
                if raw == 0 {
                    continue;
                }
                let va = if raw < base { base + raw } else { raw };
                let name = match exp.name() {
                    NameOrOrdinal::Name(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                    NameOrOrdinal::Ordinal(ord) => format!("#{ord}"),
                };
                if !name.is_empty() {
                    entries.push((va, name));
                }
            }
        }

        let mut pdb_loaded = false;
        let auto_pdb = binary_path.with_extension("pdb");
        let pdb_candidate: Option<&Path> = match explicit_pdb {
            Some(p) if p.is_file() => Some(p),
            _ if auto_pdb.is_file() => Some(auto_pdb.as_path()),
            _ => None,
        };

        if let Some(pdb_path) = pdb_candidate {
            if let Ok(mut syms) = load_pdb_symbols(pdb_path, base) {
                if !syms.is_empty() {
                    pdb_loaded = true;
                    entries.append(&mut syms);
                }
            }
        }

        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        entries.dedup_by(|a, b| a.0 == b.0);
        let symbol_count = entries.len();

        Self {
            entries,
            pdb_loaded,
            symbol_count,
        }
    }

    pub fn resolve(&self, addr: u64) -> Option<(&str, u64)> {
        if self.entries.is_empty() {
            return None;
        }
        let idx = self.entries.partition_point(|e| e.0 <= addr);
        if idx == 0 {
            return None;
        }
        let (sym_addr, ref name) = self.entries[idx - 1];
        let offset = addr.saturating_sub(sym_addr);
        if offset > 4 * 1024 * 1024 {
            return None;
        }
        Some((name.as_str(), offset))
    }
}

pub fn demangle_symbol(raw: &str) -> String {
    if raw.starts_with('?') {
        if let Ok(out) = undname::demangle(raw, Flags::default()) {
            return out;
        }
    }
    raw.to_string()
}

fn load_pdb_symbols(pdb_path: &Path, image_base: u64) -> anyhow::Result<Vec<(u64, String)>> {
    let file = std::fs::File::open(pdb_path)?;
    let mut pdb = pdb::PDB::open(file)?;
    let symbol_table = pdb.global_symbols()?;
    let address_map = pdb.address_map()?;
    let mut out = Vec::new();

    let mut iter = symbol_table.iter();
    while let Some(sym) = iter.next()? {
        if let Ok(pdb::SymbolData::Public(data)) = sym.parse() {
            if data.function {
                if let Some(rva) = data.offset.to_rva(&address_map) {
                    let va = image_base + u64::from(rva.0);
                    let name = format!("{}", data.name);
                    if !name.is_empty() {
                        out.push((va, name));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Statically-linked MSVC / UCRT helpers that are runtime-guarded when `cpuid` + `xgetbv` exist.
pub fn is_known_crt_simd_helper(raw: &str, demangled: &str) -> bool {
    if raw.contains("__crt_simd_") || demangled.contains("__crt_simd_") {
        return true;
    }
    let normalized = raw.trim_start_matches('_');
    matches!(
        normalized,
        "ftol2"
            | "ftol3"
            | "ftoi2"
            | "ftoui2"
            | "ftoui3"
            | "ftoul2"
            | "ftoul3"
            | "dtol3"
            | "dtoui3"
            | "dtoul3"
            | "ltod3"
            | "ltof3"
            | "ultod3"
            | "ultof3"
            | "memcpy"
            | "memmove"
            | "memset"
            | "memcmp"
            | "memchr"
            | "strlen"
            | "strnlen"
            | "wcslen"
            | "wcsnlen"
            | "strchr"
            | "strrchr"
            | "strstr"
            | "wcschr"
            | "wcsrchr"
            | "wcsstr"
            | "malloc_base"
            | "log"
            | "logf"
            | "log10"
            | "log10f"
            | "exp"
            | "expf"
            | "pow"
            | "powf"
            | "sin"
            | "sinf"
            | "cos"
            | "cosf"
            | "tan"
            | "tanf"
            | "acos"
            | "acosf"
            | "asin"
            | "asinf"
            | "atan"
            | "atanf"
            | "atan2"
            | "atan2f"
            | "ceil"
            | "ceilf"
            | "floor"
            | "floorf"
    )
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}