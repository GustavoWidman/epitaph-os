//! From where the loader takes the kernel and the initramfs.

/// Where a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source<'a> {
    /// At this path of the boot volume, which an option names.
    Named(&'a [u8]),
    /// In the loader's own file, or in memory where the boot manager put it.
    Given,
    /// At the loader's own path for it.
    Default,
    /// There is none.
    Nowhere,
}

/// The kernel for a boot entry with `options`, if the loader has one in its own
/// file or not. An option that names another one goes before that.
pub fn kernel(options: &[u8], has_own: bool) -> Source<'_> {
    match value(options, "epitaph.kernel") {
        Some(path) => Source::Named(path),
        None if has_own => Source::Given,
        None => Source::Default,
    }
}

/// The initramfs for `kernel`, if the boot manager hands one over or not. The
/// one at the loader's own path is not for a kernel in the loader's file.
pub fn initramfs<'a>(options: &'a [u8], kernel: Source<'_>, is_given: bool) -> Source<'a> {
    match value(options, "epitaph.initramfs") {
        Some(path) => Source::Named(path),
        None if is_given => Source::Given,
        None if kernel == Source::Given => Source::Nowhere,
        None => Source::Default,
    }
}

/// What the last `<key>=` of `options` says, up to a lone `--`.
fn value<'a>(options: &'a [u8], key: &str) -> Option<&'a [u8]> {
    options
        .split(|&byte| byte == b' ')
        .take_while(|&option| option != b"--")
        .filter_map(|option| option.strip_prefix(key.as_bytes())?.strip_prefix(b"="))
        .last()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What systemd-boot passes for an entry of NixOS.
    const NIXOS: &[u8] = br"initrd=\EFI\nixos\x-initrd.efi init=/nix/store/x/init root=/dev/vda2";
    const NAMED: &[u8] = b"epitaph.kernel=/a epitaph.kernel=/b epitaph.initramfs=/c ro";

    #[test]
    fn an_option_goes_before_what_is_given() {
        for has in [false, true] {
            let kernel = kernel(NAMED, has);
            assert_eq!(kernel, Source::Named(b"/b"));
            assert_eq!(initramfs(NAMED, kernel, has), Source::Named(b"/c"));
        }
    }

    #[test]
    fn a_unified_file_has_its_kernel_and_gets_the_initramfs() {
        assert_eq!(kernel(NIXOS, true), Source::Given);
        assert_eq!(initramfs(NIXOS, Source::Given, true), Source::Given);
        assert_eq!(initramfs(b"ro", Source::Given, false), Source::Nowhere);
    }

    #[test]
    fn without_either_the_files_have_their_usual_paths() {
        for options in [&b""[..], b"ro -- epitaph.kernel=/a epitaph.initramfs=/c"] {
            let kernel = kernel(options, false);
            assert_eq!(kernel, Source::Default);
            assert_eq!(initramfs(options, kernel, false), Source::Default);
        }
    }
}
