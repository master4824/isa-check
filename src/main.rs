mod isa;
mod scanner;
mod symbols;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use isa::CpuTarget;
use scanner::{diff_reports, scan_path, BinaryReport, DiffReport, ScanOptions};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Parser, Debug)]
#[command(
    name = "isa-check",
    version,
    about = "x86/x86-64 ISA regression & symbol blame gate for PE, ELF, Mach-O, and .whl binaries",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Binary or wheel (.exe, .dll, .pyd, .asi, .so, .dylib, .whl)
    target_file: Option<PathBuf>,

    /// Target CPU or baseline (e.g. ivy-bridge, i3-3210, nehalem, v2, avx, haswell, v3)
    #[arg(long, short = 't')]
    target: Option<CpuTarget>,

    /// Alias for --target (fail CI if binary exceeds this ISA, e.g. avx, sse4.2, v2, v3)
    #[arg(long)]
    fail_above: Option<CpuTarget>,

    /// Optional explicit PDB file path for PE symbol resolution
    #[arg(long)]
    pdb: Option<PathBuf>,

    /// Whitelist symbol pattern (glob, e.g. "*_avx2*"). Repeatable.
    #[arg(long)]
    allow_symbol: Vec<String>,

    /// Count runtime-guarded MSVC/UCRT SIMD helpers toward the failure gate
    #[arg(long)]
    include_crt: bool,

    /// Fail on TZCNT/LZCNT even though they decode as BSF/BSR (no SIGILL) on pre-Haswell Intel CPUs
    #[arg(long)]
    strict_semantics: bool,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Maximum culprit symbols to show in text mode
    #[arg(long, default_value_t = 15)]
    top: usize,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Compare two builds and report ONLY newly introduced ISA regressions
    Diff {
        /// Baseline (known-good) binary or wheel
        old_file: PathBuf,
        /// New candidate binary or wheel
        new_file: PathBuf,
        #[arg(long, short = 't')]
        target: Option<CpuTarget>,
        #[arg(long)]
        fail_above: Option<CpuTarget>,
        #[arg(long)]
        allow_symbol: Vec<String>,
        #[arg(long)]
        include_crt: bool,
        #[arg(long)]
        strict_semantics: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Exit with code 1 if a regression is found
        #[arg(long)]
        fail_on_regression: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    if let Some(Commands::Diff {
        old_file,
        new_file,
        target,
        fail_above,
        allow_symbol,
        include_crt,
        strict_semantics,
        format,
        fail_on_regression,
    }) = cli.command
    {
        let gate = fail_above.or(target);
        let opts = ScanOptions {
            target: gate,
            explicit_pdb: None,
            allow_symbols: &allow_symbol,
            include_crt,
            strict_semantics,
        };
        let old_reps = scan_path(&old_file, opts)?;
        let new_reps = scan_path(&new_file, opts)?;
        let diff = diff_reports(&old_reps[0], &new_reps[0], opts);

        match format {
            OutputFormat::Json | OutputFormat::Sarif => {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            }
            OutputFormat::Text => print_diff_text(&diff),
        }

        return Ok(if fail_on_regression && diff.regressed {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        });
    }

    let Some(path) = cli.target_file else {
        use clap::CommandFactory;
        Cli::command().print_help()?;
        println!();
        return Ok(ExitCode::from(2));
    };

    let gate = cli.fail_above.or(cli.target);
    let opts = ScanOptions {
        target: gate,
        explicit_pdb: cli.pdb.as_deref(),
        allow_symbols: &cli.allow_symbol,
        include_crt: cli.include_crt,
        strict_semantics: cli.strict_semantics,
    };
    let reports = scan_path(&path, opts)?;

    match cli.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&reports)?),
        OutputFormat::Sarif => println!("{}", serde_json::to_string_pretty(&to_sarif(&reports))?),
        OutputFormat::Text => {
            for r in &reports {
                print_report_text(r, gate, cli.top, cli.include_crt, cli.strict_semantics);
            }
        }
    }

    let all_ok = reports.iter().all(|r| r.passed);
    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn print_report_text(
    r: &BinaryReport,
    gate: Option<CpuTarget>,
    top: usize,
    include_crt: bool,
    strict_semantics: bool,
) {
    let status = if r.target_checked.is_some() {
        if r.passed { "PASS" } else { "FAIL" }
    } else {
        "INFO"
    };

    println!("============================================================");
    println!("[{status}] {}", r.artifact);
    println!(
        "Format: {} ({}, {}-bit) | Symbols: {} (PDB: {})",
        r.format,
        r.arch,
        r.bitness,
        r.symbol_count,
        if r.pdb_loaded { "loaded" } else { "no" }
    );
    if r.min_level_str == r.raw_max_level_str {
        println!(
            "Effective ISA: {} | Decoded instructions: {}",
            r.min_level_str, r.decoded_instructions
        );
    } else {
        println!(
            "Effective ISA: {} (raw max with guarded CRT: {}) | Decoded instructions: {}",
            r.min_level_str, r.raw_max_level_str, r.decoded_instructions
        );
    }
    if let Some(ref tgt) = r.target_checked {
        println!("Target Gate: {tgt}");
    }
    if let Some(ref cc) = r.compiler_comment {
        println!("Compiler (.comment): {cc}");
    }
    println!(
        "Runtime Dispatch Signals: cpuid={} | xgetbv={}",
        r.cpuid_count, r.xgetbv_count
    );
    if r.cpuid_without_xgetbv {
        println!("  [WARN] AVX+ instructions and `cpuid` found, but NO `xgetbv` (OSXSAVE check missing?)");
    }
    if r.crt_guarded_count > 0 && !include_crt {
        println!(
            "  [INFO] {} guarded CRT/runtime helper entries separated (use --include-crt to enforce)",
            r.crt_guarded_count
        );
    }
    if r.soft_alias_count > 0 && !strict_semantics {
        println!(
            "  [INFO] {} TZCNT/LZCNT entries decode as BSF/BSR on pre-Haswell Intel CPUs (no SIGILL; use --strict-semantics to fail)",
            r.soft_alias_count
        );
    }

    if !r.features.is_empty() {
        let summary: Vec<String> = r
            .features
            .iter()
            .map(|(k, v)| format!("{k}({v})"))
            .collect();
        println!("Extensions (all): {}", summary.join(", "));
    } else {
        println!("Extensions: baseline only (no SSE3+/AVX/BMI instructions)");
    }

    let active_findings: Vec<_> = r
        .findings
        .iter()
        .filter(|f| {
            if f.allowed {
                return false;
            }
            if !include_crt && f.crt_guarded {
                return false;
            }
            if let Some(t) = gate {
                if t.supports(&f.feature) {
                    return false;
                }
            }
            true
        })
        .collect();

    if !active_findings.is_empty() {
        println!("\nActionable Findings:");
        for f in active_findings.iter().take(top) {
            let mut tags = Vec::new();
            if f.soft_alias {
                tags.push("no-SIGILL: bsf/bsr alias");
            }
            if f.crt_guarded {
                tags.push("crt-guarded");
            }
            let tag_str = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            println!(
                "  - {:<8} | {:>5}x | {} @ {} -> `{}`{}",
                f.feature, f.count, f.symbol, f.first_va, f.sample_insn, tag_str
            );
        }
        if active_findings.len() > top {
            println!("  ... and {} more (use --top or --format json)", active_findings.len() - top);
        }
    } else if r.target_checked.is_some() {
        println!("\nNo unguarded instructions exceed the target gate.");
    }
}

fn print_diff_text(d: &DiffReport) {
    println!("============================================================");
    println!(
        "[{}] ISA DIFF: {} -> {}",
        if d.regressed { "REGRESSION" } else { "OK" },
        d.old_artifact,
        d.new_artifact
    );
    println!("Effective ISA: {} -> {}", d.old_level, d.new_level);
    if d.old_compiler != d.new_compiler {
        println!(
            "Compiler Change: {:?} -> {:?}",
            d.old_compiler.as_deref().unwrap_or("?"),
            d.new_compiler.as_deref().unwrap_or("?")
        );
    }
    if !d.new_features.is_empty() {
        println!("Newly Introduced Extensions: {}", d.new_features.join(", "));
    }
    if !d.new_offenders.is_empty() {
        println!("\nNewly Affected Functions:");
        for f in d.new_offenders.iter().take(20) {
            println!(
                "  + {:<8} ({}) {}x in {} @ {} -> `{}`",
                f.feature, f.level_str, f.count, f.symbol, f.first_va, f.sample_insn
            );
        }
    } else {
        println!("No new ISA regressions detected.");
    }
}

fn to_sarif(reports: &[BinaryReport]) -> serde_json::Value {
    let mut results = Vec::new();
    for r in reports {
        for f in &r.findings {
            if f.allowed || f.crt_guarded || f.soft_alias {
                continue;
            }
            results.push(json!({
                "ruleId": format!("isa-check/{}", f.feature),
                "level": if r.passed { "note" } else { "error" },
                "message": {
                    "text": format!(
                        "{} uses {}x {} ({}) at {} (`{}`)",
                        f.symbol, f.count, f.feature, f.level_str, f.first_va, f.sample_insn
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": r.artifact }
                    }
                }]
            }));
        }
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "isa-check",
                    "version": env!("CARGO_PKG_VERSION")
                }
            },
            "results": results
        }]
    })
}