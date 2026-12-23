use crate::isa::{classify_feature, is_bsf_bsr_alias, CpuTarget, IsaLevel};
use crate::symbols::{demangle_symbol, glob_match, is_known_crt_simd_helper, SymbolResolver};
use anyhow::{bail, Context, Result};
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, Mnemonic};
use object::{Architecture, BinaryFormat, Object, ObjectSection, SectionKind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct FunctionFinding {
    pub raw_symbol: String,
    pub symbol: String,
    pub feature: String,
    pub level: IsaLevel,
    pub level_str: String,
    pub count: u64,
    pub first_va: String,
    pub sample_insn: String,
    pub crt_guarded: bool,
    pub soft_alias: bool,
    pub allowed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BinaryReport {
    pub artifact: String,
    pub format: String,
    pub arch: String,
    pub bitness: u32,
    pub pdb_loaded: bool,
    pub symbol_count: usize,
    pub min_level: IsaLevel,
    pub min_level_str: String,
    pub raw_max_level_str: String,
    pub decoded_instructions: u64,
    pub cpuid_count: u64,
    pub xgetbv_count: u64,
    pub cpuid_without_xgetbv: bool,
    pub compiler_comment: Option<String>,
    pub features: BTreeMap<String, u64>,
    pub findings: Vec<FunctionFinding>,
    pub crt_guarded_count: usize,
    pub soft_alias_count: usize,
    pub target_checked: Option<String>,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub old_artifact: String,
    pub new_artifact: String,
    pub old_level: String,
    pub new_level: String,
    pub old_compiler: Option<String>,
    pub new_compiler: Option<String>,
    pub new_features: Vec<String>,
    pub new_offenders: Vec<FunctionFinding>,
    pub regressed: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions<'a> {
    pub target: Option<CpuTarget>,
    pub explicit_pdb: Option<&'a Path>,
    pub allow_symbols: &'a [String],
    pub include_crt: bool,
    pub strict_semantics: bool,
}

pub fn scan_path(path: &Path, opts: ScanOptions<'_>) -> Result<Vec<BinaryReport>> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "whl" || ext == "zip" {
        return scan_archive(path, opts);
    }

    let bytes = std::fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;
    let report = scan_bytes(&path.display().to_string(), &bytes, path, opts)?;
    Ok(vec![report])
}

fn scan_archive(path: &Path, opts: ScanOptions<'_>) -> Result<Vec<BinaryReport>> {
    let file = std::fs::File::open(path)?;
    let mut zip = zip::ZipArchive::new(file)?;
    let mut reports = Vec::new();

    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        if !entry.is_file() {
            continue;
        }
        let name = entry.name().to_string();
        let low = name.to_ascii_lowercase();
        let is_native = low.ends_with(".pyd")
            || low.ends_with(".dll")
            || low.ends_with(".exe")
            || low.ends_with(".so")
            || low.contains(".so.")
            || low.ends_with(".dylib");
        if !is_native {
            continue;
        }
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut buf)?;
        let entry_opts = ScanOptions {
            explicit_pdb: None,
            ..opts
        };
        if let Ok(rep) = scan_bytes(
            &format!("{}::{}", path.display(), name),
            &buf,
            Path::new(&name),
            entry_opts,
        ) {
            reports.push(rep);
        }
    }

    if reports.is_empty() {
        bail!("No x86/x86-64 native binaries found inside archive {}", path.display());
    }
    Ok(reports)
}

pub fn scan_bytes(
    label: &str,
    bytes: &[u8],
    path_hint: &Path,
    opts: ScanOptions<'_>,
) -> Result<BinaryReport> {
    let file = object::File::parse(bytes).with_context(|| format!("Unsupported binary format: {label}"))?;

    let (bitness, arch_name) = match file.architecture() {
        Architecture::X86_64 => (64u32, "x86_64"),
        Architecture::I386 => (32u32, "x86"),
        other => bail!("Unsupported architecture {other:?} in {label} (x86/x86-64 only)"),
    };

    let format_name = match file.format() {
        BinaryFormat::Pe => "PE",
        BinaryFormat::Elf => "ELF",
        BinaryFormat::MachO => "Mach-O",
        BinaryFormat::Coff => "COFF",
        other => return Err(anyhow::anyhow!("Format {other:?} not handled")),
    };

    let resolver = SymbolResolver::build(&file, path_hint, opts.explicit_pdb);
    let compiler_comment = extract_compiler_comment(&file);

    let base_level = if bitness == 64 {
        IsaLevel::V1
    } else {
        IsaLevel::X86Baseline
    };
    let mut raw_max_level = base_level;
    let mut decoded_instructions: u64 = 0;
    let mut cpuid_count: u64 = 0;
    let mut xgetbv_count: u64 = 0;
    let mut features: BTreeMap<String, u64> = BTreeMap::new();

    struct Acc {
        display_symbol: String,
        level: IsaLevel,
        count: u64,
        first_va: u64,
        sample_insn: String,
        soft_alias: bool,
        allowed: bool,
    }

    let mut grouped: BTreeMap<(String, String), Acc> = BTreeMap::new();
    let mut formatter = IntelFormatter::new();
    let mut instr = iced_x86::Instruction::default();
    let mut disasm_buf = String::new();

    for section in file.sections() {
        if section.kind() != SectionKind::Text {
            continue;
        }
        let Ok(data) = section.data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }

        let mut decoder = Decoder::with_ip(bitness, data, section.address(), DecoderOptions::NONE);
        while decoder.can_decode() {
            decoder.decode_out(&mut instr);
            if instr.is_invalid() {
                continue;
            }
            decoded_instructions += 1;

            let mnemonic = instr.mnemonic();
            match mnemonic {
                Mnemonic::Cpuid => cpuid_count += 1,
                Mnemonic::Xgetbv => xgetbv_count += 1,
                _ => {}
            }

            let mut matched: Option<(&'static str, IsaLevel)> = None;
            for &feat in instr.cpuid_features() {
                if let Some((fname, lvl)) = classify_feature(feat) {
                    matched = Some(match matched {
                        Some((prev_n, prev_l)) if prev_l >= lvl => (prev_n, prev_l),
                        _ => (fname, lvl),
                    });
                }
            }

            if let Some((fname, lvl)) = matched {
                *features.entry(fname.to_string()).or_insert(0) += 1;
                if lvl > raw_max_level {
                    raw_max_level = lvl;
                }

                let (raw_sym, disp_sym, is_allowed) = match resolver.resolve(instr.ip()) {
                    Some((sym_name, _off)) => {
                        let demangled = demangle_symbol(sym_name);
                        let allow = opts
                            .allow_symbols
                            .iter()
                            .any(|p| glob_match(p, sym_name) || glob_match(p, &demangled));
                        (sym_name.to_string(), demangled, allow)
                    }
                    None => {
                        let sec = format!("<section:{}>", section.name().unwrap_or("?"));
                        (sec.clone(), sec, false)
                    }
                };

                let soft_alias = is_bsf_bsr_alias(mnemonic);
                let key = (raw_sym, fname.to_string());
                grouped
                    .entry(key)
                    .and_modify(|a| {
                        a.count += 1;
                        a.soft_alias = a.soft_alias && soft_alias;
                    })
                    .or_insert_with(|| {
                        disasm_buf.clear();
                        formatter.format(&instr, &mut disasm_buf);
                        Acc {
                            display_symbol: disp_sym,
                            level: lvl,
                            count: 1,
                            first_va: instr.ip(),
                            sample_insn: disasm_buf.clone(),
                            soft_alias,
                            allowed: is_allowed,
                        }
                    });
            }
        }
    }

    let has_os_dispatch_guard = cpuid_count > 0 && xgetbv_count > 0;
    let mut min_level = base_level;
    let mut crt_guarded_count = 0usize;
    let mut soft_alias_count = 0usize;

    let mut findings: Vec<FunctionFinding> = grouped
        .into_iter()
        .map(|((raw_symbol, feature), a)| {
            let crt_guarded =
                has_os_dispatch_guard && is_known_crt_simd_helper(&raw_symbol, &a.display_symbol);
            if crt_guarded {
                crt_guarded_count += 1;
            }
            if a.soft_alias {
                soft_alias_count += 1;
            }

            let counts_for_gate = !a.allowed
                && (opts.include_crt || !crt_guarded)
                && (opts.strict_semantics || !a.soft_alias);
            if counts_for_gate && a.level > min_level {
                min_level = a.level;
            }

            FunctionFinding {
                raw_symbol,
                symbol: a.display_symbol,
                feature,
                level: a.level,
                level_str: a.level.format_for_bitness(bitness).to_string(),
                count: a.count,
                first_va: format!("0x{:x}", a.first_va),
                sample_insn: a.sample_insn,
                crt_guarded,
                soft_alias: a.soft_alias,
                allowed: a.allowed,
            }
        })
        .collect();

    findings.sort_by(|a, b| {
        a.crt_guarded
            .cmp(&b.crt_guarded)
            .then_with(|| b.level.cmp(&a.level))
            .then_with(|| b.count.cmp(&a.count))
    });

    let passed = match opts.target {
        None => true,
        Some(t) => !findings.iter().any(|f| {
            if f.allowed {
                return false;
            }
            if !opts.include_crt && f.crt_guarded {
                return false;
            }
            if !opts.strict_semantics && f.soft_alias {
                return false;
            }
            !t.supports(&f.feature)
        }),
    };

    let has_avx_or_higher = features
        .keys()
        .any(|k| k.starts_with("AVX") || k == "FMA" || k == "F16C");
    let cpuid_without_xgetbv = has_avx_or_higher && cpuid_count > 0 && xgetbv_count == 0;

    Ok(BinaryReport {
        artifact: label.to_string(),
        format: format_name.to_string(),
        arch: arch_name.to_string(),
        bitness,
        pdb_loaded: resolver.pdb_loaded,
        symbol_count: resolver.symbol_count,
        min_level,
        min_level_str: min_level.format_for_bitness(bitness).to_string(),
        raw_max_level_str: raw_max_level.format_for_bitness(bitness).to_string(),
        decoded_instructions,
        cpuid_count,
        xgetbv_count,
        cpuid_without_xgetbv,
        compiler_comment,
        features,
        findings,
        crt_guarded_count,
        soft_alias_count,
        target_checked: opts.target.map(|t| t.label().to_string()),
        passed,
    })
}

pub fn diff_reports(old: &BinaryReport, new: &BinaryReport, opts: ScanOptions<'_>) -> DiffReport {
    let old_feats: BTreeSet<&str> = old.features.keys().map(|s| s.as_str()).collect();
    let new_features: Vec<String> = new
        .features
        .keys()
        .filter(|k| !old_feats.contains(k.as_str()))
        .cloned()
        .collect();

    let old_pairs: BTreeSet<(&str, &str)> = old
        .findings
        .iter()
        .map(|f| (f.raw_symbol.as_str(), f.feature.as_str()))
        .collect();

    let new_offenders: Vec<FunctionFinding> = new
        .findings
        .iter()
        .filter(|f| {
            if f.allowed {
                return false;
            }
            if !opts.include_crt && f.crt_guarded {
                return false;
            }
            if !opts.strict_semantics && f.soft_alias {
                return false;
            }
            if let Some(t) = opts.target {
                if t.supports(&f.feature) {
                    return false;
                }
            }
            !old_pairs.contains(&(f.raw_symbol.as_str(), f.feature.as_str()))
        })
        .cloned()
        .collect();

    let regressed = match opts.target {
        Some(_) => !new_offenders.is_empty(),
        None => new.min_level > old.min_level || !new_offenders.is_empty(),
    };

    DiffReport {
        old_artifact: old.artifact.clone(),
        new_artifact: new.artifact.clone(),
        old_level: old.min_level_str.clone(),
        new_level: new.min_level_str.clone(),
        old_compiler: old.compiler_comment.clone(),
        new_compiler: new.compiler_comment.clone(),
        new_features,
        new_offenders,
        regressed,
    }
}

fn extract_compiler_comment(file: &object::File<'_>) -> Option<String> {
    let sec = file.section_by_name(".comment")?;
    let data = sec.data().ok()?;
    let mut parts = Vec::new();
    for slice in data.split(|&b| b == 0) {
        if let Ok(s) = std::str::from_utf8(slice) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !parts.contains(&trimmed.to_string()) {
                parts.push(trimmed.to_string());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.into_iter().take(3).collect::<Vec<_>>().join(" | "))
    }
}