use iced_x86::{CpuidFeature, Mnemonic};
use serde::Serialize;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsaLevel {
    X86Baseline,
    V1,
    V2,
    V3,
    V4,
}

impl IsaLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            IsaLevel::X86Baseline => "x86-32",
            IsaLevel::V1 => "x86-64-v1",
            IsaLevel::V2 => "x86-64-v2",
            IsaLevel::V3 => "x86-64-v3",
            IsaLevel::V4 => "x86-64-v4",
        }
    }

    pub fn format_for_bitness(&self, bitness: u32) -> &'static str {
        if bitness == 32 {
            match self {
                IsaLevel::X86Baseline | IsaLevel::V1 => "x86-32 (SSE2)",
                IsaLevel::V2 => "x86-32 (SSE3/4.x)",
                IsaLevel::V3 => "x86-32 (AVX/AVX2/BMI/FMA)",
                IsaLevel::V4 => "x86-32 (AVX-512)",
            }
        } else {
            self.as_str()
        }
    }
}

/// On pre-Haswell Intel CPUs (e.g. Ivy Bridge i3-3210), TZCNT (F3 0F BC) and
/// LZCNT (F3 0F BD) decode as BSF/BSR instead of raising SIGILL.
pub fn is_bsf_bsr_alias(mnemonic: Mnemonic) -> bool {
    matches!(mnemonic, Mnemonic::Tzcnt | Mnemonic::Lzcnt)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuTarget {
    X86_32Sse2,
    V1,
    Core2,
    Nehalem,
    V2,
    SandyBridge,
    IvyBridge,
    Avx,
    Haswell,
    V3,
    Broadwell,
    SkylakeX,
    V4,
}

impl CpuTarget {
    pub fn label(&self) -> &'static str {
        match self {
            CpuTarget::X86_32Sse2 => "x86-32-sse2",
            CpuTarget::V1 => "x86-64-v1",
            CpuTarget::Core2 => "core2 (SSSE3)",
            CpuTarget::Nehalem => "nehalem (SSE4.2 / POPCNT)",
            CpuTarget::V2 => "x86-64-v2",
            CpuTarget::SandyBridge => "sandy-bridge (AVX, AES)",
            CpuTarget::IvyBridge => "ivy-bridge / i3-3210 (AVX, F16C, RDRAND; no AVX2/BMI2/FMA)",
            CpuTarget::Avx => "avx (no AVX2/FMA/BMI2)",
            CpuTarget::Haswell => "haswell (AVX2, FMA, BMI1/2)",
            CpuTarget::V3 => "x86-64-v3",
            CpuTarget::Broadwell => "broadwell (v3 + ADX/RDSEED)",
            CpuTarget::SkylakeX => "skylake-x (AVX-512)",
            CpuTarget::V4 => "x86-64-v4",
        }
    }

    pub fn supports(&self, feature: &str) -> bool {
        match self {
            CpuTarget::X86_32Sse2 | CpuTarget::V1 => false,
            CpuTarget::Core2 => matches!(feature, "SSE3" | "SSSE3"),
            CpuTarget::Nehalem | CpuTarget::V2 => matches!(
                feature,
                "SSE3" | "SSSE3" | "SSE4_1" | "SSE4_2" | "POPCNT" | "CMPXCHG16B" | "LAHF_SAHF"
            ),
            CpuTarget::SandyBridge => matches!(
                feature,
                "SSE3"
                    | "SSSE3"
                    | "SSE4_1"
                    | "SSE4_2"
                    | "POPCNT"
                    | "CMPXCHG16B"
                    | "LAHF_SAHF"
                    | "AVX"
                    | "AES"
                    | "PCLMULQDQ"
            ),
            CpuTarget::IvyBridge | CpuTarget::Avx => matches!(
                feature,
                "SSE3"
                    | "SSSE3"
                    | "SSE4_1"
                    | "SSE4_2"
                    | "POPCNT"
                    | "CMPXCHG16B"
                    | "LAHF_SAHF"
                    | "AVX"
                    | "F16C"
                    | "RDRAND"
                    | "FSGSBASE"
                    | "AES"
                    | "PCLMULQDQ"
            ),
            CpuTarget::Haswell | CpuTarget::V3 => matches!(
                feature,
                "SSE3"
                    | "SSSE3"
                    | "SSE4_1"
                    | "SSE4_2"
                    | "POPCNT"
                    | "CMPXCHG16B"
                    | "LAHF_SAHF"
                    | "AVX"
                    | "F16C"
                    | "RDRAND"
                    | "FSGSBASE"
                    | "AES"
                    | "PCLMULQDQ"
                    | "AVX2"
                    | "BMI1"
                    | "BMI2"
                    | "FMA"
                    | "LZCNT"
                    | "MOVBE"
            ),
            CpuTarget::Broadwell => matches!(
                feature,
                "SSE3"
                    | "SSSE3"
                    | "SSE4_1"
                    | "SSE4_2"
                    | "POPCNT"
                    | "CMPXCHG16B"
                    | "LAHF_SAHF"
                    | "AVX"
                    | "F16C"
                    | "RDRAND"
                    | "FSGSBASE"
                    | "AES"
                    | "PCLMULQDQ"
                    | "AVX2"
                    | "BMI1"
                    | "BMI2"
                    | "FMA"
                    | "LZCNT"
                    | "MOVBE"
                    | "ADX"
                    | "RDSEED"
            ),
            CpuTarget::SkylakeX | CpuTarget::V4 => !matches!(
                feature,
                "FMA4" | "SSE4A" | "D3NOW" | "D3NOWEXT" | "AVX512_BF16" | "AVX_VNNI"
            ),
        }
    }
}

impl FromStr for CpuTarget {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x86-32" | "i686" | "sse2" => Ok(CpuTarget::X86_32Sse2),
            "v1" | "x86-64-v1" | "x86_64_v1" => Ok(CpuTarget::V1),
            "core2" | "merom" | "ssse3" => Ok(CpuTarget::Core2),
            "nehalem" | "westmere" | "sse4.2" | "sse4_2" => Ok(CpuTarget::Nehalem),
            "v2" | "x86-64-v2" | "x86_64_v2" => Ok(CpuTarget::V2),
            "sandy-bridge" | "sandybridge" => Ok(CpuTarget::SandyBridge),
            "ivy-bridge" | "ivybridge" | "i3-3210" | "i3-3120m" => Ok(CpuTarget::IvyBridge),
            "avx" => Ok(CpuTarget::Avx),
            "haswell" | "avx2" => Ok(CpuTarget::Haswell),
            "v3" | "x86-64-v3" | "x86_64_v3" => Ok(CpuTarget::V3),
            "broadwell" => Ok(CpuTarget::Broadwell),
            "skylake-x" | "skylakex" | "avx512" | "avx-512" => Ok(CpuTarget::SkylakeX),
            "v4" | "x86-64-v4" | "x86_64_v4" => Ok(CpuTarget::V4),
            other => Err(format!(
                "Unknown target '{other}'. Valid: sse2, v1, core2, nehalem, sse4.2, v2, sandy-bridge, ivy-bridge, avx, haswell, avx2, v3, broadwell, skylake-x, v4"
            )),
        }
    }
}

pub fn classify_feature(f: CpuidFeature) -> Option<(&'static str, IsaLevel)> {
    match f {
        CpuidFeature::INTEL8086
        | CpuidFeature::INTEL8086_ONLY
        | CpuidFeature::INTEL186
        | CpuidFeature::INTEL286
        | CpuidFeature::INTEL286_ONLY
        | CpuidFeature::INTEL386
        | CpuidFeature::INTEL386_ONLY
        | CpuidFeature::INTEL386_A0_ONLY
        | CpuidFeature::INTEL486
        | CpuidFeature::INTEL486_A_ONLY
        | CpuidFeature::X64
        | CpuidFeature::FPU
        | CpuidFeature::FPU287
        | CpuidFeature::FPU287XL_ONLY
        | CpuidFeature::FPU387
        | CpuidFeature::FPU387SL_ONLY
        | CpuidFeature::CMOV
        | CpuidFeature::CX8
        | CpuidFeature::FXSR
        | CpuidFeature::MMX
        | CpuidFeature::SSE
        | CpuidFeature::SSE2
        | CpuidFeature::SYSCALL
        | CpuidFeature::CPUID
        | CpuidFeature::TSC
        | CpuidFeature::SEP
        | CpuidFeature::CLFSH
        | CpuidFeature::PAUSE
        | CpuidFeature::MULTIBYTENOP => None,

        CpuidFeature::SSE3 => Some(("SSE3", IsaLevel::V2)),
        CpuidFeature::SSSE3 => Some(("SSSE3", IsaLevel::V2)),
        CpuidFeature::SSE4_1 => Some(("SSE4_1", IsaLevel::V2)),
        CpuidFeature::SSE4_2 => Some(("SSE4_2", IsaLevel::V2)),
        CpuidFeature::POPCNT => Some(("POPCNT", IsaLevel::V2)),
        CpuidFeature::CMPXCHG16B => Some(("CMPXCHG16B", IsaLevel::V2)),
        CpuidFeature::AES => Some(("AES", IsaLevel::V2)),
        CpuidFeature::PCLMULQDQ => Some(("PCLMULQDQ", IsaLevel::V2)),
        CpuidFeature::RDRAND => Some(("RDRAND", IsaLevel::V2)),
        CpuidFeature::FSGSBASE => Some(("FSGSBASE", IsaLevel::V2)),

        CpuidFeature::AVX => Some(("AVX", IsaLevel::V3)),
        CpuidFeature::F16C => Some(("F16C", IsaLevel::V3)),
        CpuidFeature::AVX2 => Some(("AVX2", IsaLevel::V3)),
        CpuidFeature::BMI1 => Some(("BMI1", IsaLevel::V3)),
        CpuidFeature::BMI2 => Some(("BMI2", IsaLevel::V3)),
        CpuidFeature::FMA => Some(("FMA", IsaLevel::V3)),
        CpuidFeature::LZCNT => Some(("LZCNT", IsaLevel::V3)),
        CpuidFeature::MOVBE => Some(("MOVBE", IsaLevel::V3)),

        CpuidFeature::ADX => Some(("ADX", IsaLevel::V3)),
        CpuidFeature::RDSEED => Some(("RDSEED", IsaLevel::V3)),
        CpuidFeature::SHA => Some(("SHA", IsaLevel::V3)),
        CpuidFeature::GFNI => Some(("GFNI", IsaLevel::V3)),
        CpuidFeature::VAES => Some(("VAES", IsaLevel::V3)),
        CpuidFeature::FMA4 => Some(("FMA4", IsaLevel::V3)),
        CpuidFeature::SSE4A => Some(("SSE4A", IsaLevel::V2)),
        CpuidFeature::D3NOW => Some(("3DNOW", IsaLevel::V2)),
        CpuidFeature::D3NOWEXT => Some(("3DNOWEXT", IsaLevel::V2)),

        CpuidFeature::AVX512F => Some(("AVX512F", IsaLevel::V4)),
        CpuidFeature::AVX512BW => Some(("AVX512BW", IsaLevel::V4)),
        CpuidFeature::AVX512CD => Some(("AVX512CD", IsaLevel::V4)),
        CpuidFeature::AVX512DQ => Some(("AVX512DQ", IsaLevel::V4)),
        CpuidFeature::AVX512VL => Some(("AVX512VL", IsaLevel::V4)),
        CpuidFeature::AVX512ER => Some(("AVX512ER", IsaLevel::V4)),
        CpuidFeature::AVX512PF => Some(("AVX512PF", IsaLevel::V4)),
        CpuidFeature::AVX512_BF16 => Some(("AVX512_BF16", IsaLevel::V4)),
        CpuidFeature::AVX512_VNNI => Some(("AVX512_VNNI", IsaLevel::V4)),
        CpuidFeature::AVX512_VBMI => Some(("AVX512_VBMI", IsaLevel::V4)),
        CpuidFeature::AVX512_VBMI2 => Some(("AVX512_VBMI2", IsaLevel::V4)),
        CpuidFeature::AVX512_BITALG => Some(("AVX512_BITALG", IsaLevel::V4)),
        CpuidFeature::AVX512_IFMA => Some(("AVX512_IFMA", IsaLevel::V4)),
        CpuidFeature::AVX512_VPOPCNTDQ => Some(("AVX512_VPOPCNTDQ", IsaLevel::V4)),
        CpuidFeature::AVX512_FP16 => Some(("AVX512_FP16", IsaLevel::V4)),
        CpuidFeature::AVX512_4FMAPS => Some(("AVX512_4FMAPS", IsaLevel::V4)),
        CpuidFeature::AVX512_4VNNIW => Some(("AVX512_4VNNIW", IsaLevel::V4)),
        CpuidFeature::AVX512_VP2INTERSECT => Some(("AVX512_VP2INTERSECT", IsaLevel::V4)),

        _ => None,
    }
}