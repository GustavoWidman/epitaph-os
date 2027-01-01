//! The kernel that `systemctl kexec` starts.

use unit::entries::{default, other_settings, spent, Entry, Kernel};

const LINUX: &str = "title NixOS\nlinux /EFI/nixos/linux.efi\ninitrd /EFI/nixos/initrd.efi\n\
    options init=/nix/store/x/init quiet\n";
/// What NixOS's installer writes for a generation with Epitaph.
const EPITAPH: &str = "title NixOS\nsort-key nixos\nversion Generation 2 NixOS (Epitaph 1.2.3)\n\
    linux /EFI/nixos/aa-epitaph-1.2.3-kernel.efi\ninitrd /EFI/nixos/bb-epitaph-initramfs.efi\n\
    options init=/nix/store/x/init root=/dev/vda2 epitaph.trial=300\nmachine-id 1\n";
const CONFIG: &str = "timeout 5\ndefault nixos-1.conf\npreferred nixos-two.conf\n";

fn chosen(config: &str, files: &[(&str, &str)]) -> Result<String, String> {
    let entries: Vec<Entry> = files
        .iter()
        .filter_map(|(name, text)| Entry::parse(name, text))
        .collect();
    default(config, &entries).map(|entry| entry.id.clone())
}

#[test]
fn an_entry_is_preferred_while_it_has_tries() {
    let started = |name| chosen(CONFIG, &[(name, EPITAPH), ("nixos-1.conf", LINUX)]).unwrap();
    assert_eq!(started("nixos-two+1.conf"), "nixos-two.conf");
    assert_eq!(started("nixos-two+1-2.conf"), "nixos-two.conf");
    assert_eq!(started("nixos-two.conf"), "nixos-two.conf");
    assert_eq!(started("nixos-two+0-1.conf"), "nixos-1.conf");
    assert_eq!(started("nixos-six+1.conf"), "nixos-1.conf");
}

#[test]
fn a_preferred_entry_without_a_try_is_passed_over() {
    let passed_over = |config, name| {
        let files = [(name, EPITAPH), ("nixos-1+0.conf", LINUX)];
        let entries = files.map(|(name, text)| Entry::parse(name, text).unwrap());
        spent(config, &entries).map(|entry| entry.id.clone())
    };
    let one = Some("nixos-two.conf".to_string());
    assert_eq!(passed_over(CONFIG, "NixOS-Two+0-1.conf"), one);
    assert_eq!(passed_over(CONFIG, "nixos-two+1-1.conf"), None);
    assert_eq!(passed_over(CONFIG, "nixos-two.conf"), None);
    assert_eq!(passed_over(CONFIG, "nixos-six+0-1.conf"), None);
    assert_eq!(passed_over("default nixos-t*", "nixos-two+0-1.conf"), None);
}

#[test]
fn an_entry_names_the_system_that_it_starts() {
    let system = |options: &str| {
        let text = format!("efi /EFI/epitaph/loader.efi\noptions {options}\n");
        let entry = Entry::parse("a.conf", &text).unwrap();
        let system = entry
            .kernel("x86_64", |_| false)
            .unwrap()
            .system()
            .map(String::from);
        system
    };
    let nixos = "init=/nix/store/a-system/init ro";
    assert_eq!(system(nixos).as_deref(), Some("/nix/store/a-system"));
    let twice = "init=/bin/sh init=/nix/store/b/init -- init=/nix/store/c/init";
    assert_eq!(system(twice).as_deref(), Some("/nix/store/b"));
    assert_eq!(system("ro -- init=/nix/store/c/init"), None);
    for program in ["init=/bin/sh ro", "init=/usr/lib/epitaph/init ro"] {
        assert_eq!(system(program), None, "{program}");
    }
}

#[test]
fn a_generation_with_the_same_settings_has_other_names() {
    let line = |name: &str, settings: &str| {
        format!("initrd=/{name}.efi init=/{name}/init {settings} panic=5")
    };
    let running = line("one", "quiet console=tty0 console=ttyS0") + "\n";
    let other = |settings| other_settings(&running, &line("two", settings));
    let says = |settings| other(settings).unwrap();
    assert_eq!(other("quiet console=tty0 console=ttyS0"), None);
    // One was started by the kernel before it, and the manager has its own.
    let ends = "quiet console=tty0 console=ttyS0 epitaph.kexec";
    assert_eq!(other(ends), None);
    let next = line("two", "quiet console=tty0 console=ttyS0") + " -- debug";
    assert_eq!(other_settings(&running, &next), None);

    assert_eq!(
        says("quiet console=tty0 console=ttyS0 epitaph.watchdog=30"),
        "epitaph.watchdog=30"
    );
    assert_eq!(says("console=tty0 console=ttyS0"), "no quiet");
    assert_eq!(
        says("debug console=tty0 console=ttyS1"),
        "debug console=ttyS1 in place of quiet console=ttyS0"
    );
    // The last one is `/dev/console`.
    assert_eq!(
        says("quiet console=ttyS0 console=tty0"),
        "the same in another order"
    );
}

#[test]
fn the_default_needs_no_try() {
    let files = [("NixOS-Two+0-1.conf", EPITAPH), ("nixos-1.conf", LINUX)];
    let started = |config| chosen(config, &files);
    assert_eq!(started("default nixos-t*").unwrap(), "nixos-two.conf");
    let last = "default nixos-1.conf\n# default x\ndefault\tNIXOS-TWO.conf";
    assert_eq!(started(last).unwrap(), "nixos-two.conf");
}

#[test]
fn nothing_is_guessed() {
    let files = [
        ("nixos-two+1.conf", EPITAPH),
        ("nixos-ten+1.conf", EPITAPH),
        ("empty.conf", "title Nothing"),
        ("nixos-two+1.conf.new", EPITAPH),
    ];
    for config in [
        "",
        "default gone.conf",
        "default empty.conf",
        "default @saved",
        "default nixos-t*",
    ] {
        assert!(chosen(config, &files).is_err(), "{config}");
    }
}

#[test]
fn the_loader_has_files_of_its_own() {
    let text = "efi \\EFI\\epitaph\\loader-aarch64.efi\noptions root=/dev/vda1\n\
        options ro -- a\n";
    let kernel = Entry::parse("e.conf", text)
        .unwrap()
        .kernel("aarch64", |_| false);
    assert_eq!(
        kernel,
        Ok(Kernel {
            kernel: "/EFI/epitaph/kernel-aarch64.elf".into(),
            initramfs: "/EFI/epitaph/initramfs-aarch64.cpio".into(),
            needs_initramfs: false,
            command_line: "root=/dev/vda1 ro epitaph.kexec -- a".into(),
        })
    );
}

#[test]
fn an_entry_of_nixos_has_the_kernel_in_its_program() {
    let has_kernel = |path: &str| path == "/EFI/nixos/aa-epitaph-1.2.3-kernel.efi";
    for file in ["nixos-a+1.conf", "nixos-a+0-1.conf", "nixos-a.conf"] {
        let entry = Entry::parse(file, EPITAPH).unwrap();
        assert_eq!(entry.id, "nixos-a.conf");
        let kernel = entry.kernel("x86_64", has_kernel).unwrap();
        assert_eq!(kernel.system(), Some("/nix/store/x"));
        assert_eq!(
            kernel,
            Kernel {
                kernel: "/EFI/nixos/aa-epitaph-1.2.3-kernel.efi".into(),
                initramfs: "/EFI/nixos/bb-epitaph-initramfs.efi".into(),
                needs_initramfs: true,
                command_line: "init=/nix/store/x/init root=/dev/vda2 epitaph.trial=300 \
                    epitaph.kexec"
                    .into(),
            }
        );
    }
    // A Linux of NixOS has its kernel elsewhere.
    let linux = Entry::parse("nixos-a.conf", LINUX).unwrap();
    assert!(linux.kernel("x86_64", has_kernel).is_err());
    for initrds in ["", "initrd /a\ninitrd /b\n"] {
        let text = EPITAPH.replace("initrd /EFI/nixos/bb-epitaph-initramfs.efi\n", initrds);
        let entry = Entry::parse("nixos-a.conf", &text).unwrap();
        assert!(entry
            .kernel("x86_64", has_kernel)
            .unwrap_err()
            .contains("initrd"));
    }
}

#[test]
fn another_system_is_refused() {
    let entry = Entry::parse("nixos-1.conf", LINUX).unwrap();
    assert!(entry
        .kernel("x86_64", |_| false)
        .unwrap_err()
        .contains("nixos-1.conf"));
}
