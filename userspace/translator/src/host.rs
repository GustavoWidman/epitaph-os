//! Select optional instructions once in the process that runs them.

use translate::Features;

pub(crate) fn features() -> Features {
    #[cfg(target_arch = "aarch64")]
    {
        Features {
            rcpc: std::arch::is_aarch64_feature_detected!("rcpc"),
            lse: std::arch::is_aarch64_feature_detected!("lse"),
            ..Features::default()
        }
    }
    #[cfg(target_arch = "x86_64")]
    Features::default()
}
