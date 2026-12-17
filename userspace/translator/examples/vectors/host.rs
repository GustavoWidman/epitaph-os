//! Select optional instructions once in the process that runs them.

use translate::Features;

pub(crate) fn features() -> Features {
    #[cfg(target_arch = "aarch64")]
    {
        Features {
            crc32: std::arch::is_aarch64_feature_detected!("crc"),
            rcpc: std::arch::is_aarch64_feature_detected!("rcpc"),
            rcpc2: std::arch::is_aarch64_feature_detected!("rcpc2"),
            flagm: std::arch::is_aarch64_feature_detected!("flagm"),
            sha: std::arch::is_aarch64_feature_detected!("sha2"),
            aes: std::arch::is_aarch64_feature_detected!("aes"),
            carryless: std::arch::is_aarch64_feature_detected!("pmull"),
            lse: std::arch::is_aarch64_feature_detected!("lse"),
            ..Features::default()
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        Features {
            crc32: std::arch::is_x86_feature_detected!("sse4.2"),
            sha: std::arch::is_x86_feature_detected!("sha"),
            aes: std::arch::is_x86_feature_detected!("aes"),
            carryless: std::arch::is_x86_feature_detected!("pclmulqdq"),
            popcnt: std::arch::is_x86_feature_detected!("popcnt"),
            ssse3: std::arch::is_x86_feature_detected!("ssse3"),
            fma: std::arch::is_x86_feature_detected!("fma"),
            ..Features::default()
        }
    }
}
