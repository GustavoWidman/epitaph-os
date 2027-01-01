//! The kernel that `systemctl kexec` starts.

use unit::entries::{default, other_settings, spent, Entry, Kernel};

const EPITAPH: &str = "title Epitaph (NixOS)\nversion 3\nsort-key epitaph\n\
    linux /EFI/epitaph/aa-loader.efi\n\
    options epitaph.kernel=/EFI/epitaph/bb-kernel.elf \
    epitaph.initramfs=/EFI/epitaph/cc-initramfs.cpio epitaph.entry=epitaph-one root=/dev/vda2 \
    epitaph.trial=300 panic=5\n";
const NIXOS: &str = "title NixOS\nlinux /EFI/nixos/linux.efi\ninitrd /EFI/nixos/initrd.efi\n\
    options init=/nix/store/x/init quiet\n";
const CONFIG: &str = "timeout 5\ndefault nixos-1.conf\npreferred epitaph-one.conf\n";

fn chosen(config: &str, files: &[(&str, &str)]) -> Result<String, String> {
    let entries: Vec<Entry> = files
        .iter()
        .filter_map(|(name, text)| Entry::parse(name, text))
        .collect();
    default(config, &entries).map(|entry| entry.id.clone())
}

#[test]
fn an_entry_is_preferred_while_it_has_tries() {
    let started = |name| chosen(CONFIG, &[(name, EPITAPH), ("nixos-1.conf", NIXOS)]).unwrap();
    assert_eq!(started("epitaph-one+1.conf"), "epitaph-one.conf");
    assert_eq!(started("epitaph-one+1-2.conf"), "epitaph-one.conf");
    assert_eq!(started("epitaph-one.conf"), "epitaph-one.conf");
    assert_eq!(started("epitaph-one+0-1.conf"), "nixos-1.conf");
    assert_eq!(started("epitaph-two+1.conf"), "nixos-1.conf");
}

#[test]
fn a_preferred_entry_without_a_try_is_passed_over() {
    let passed_over = |config, name| {
        let files = [(name, EPITAPH), ("nixos-1+0.conf", NIXOS)];
        let entries = files.map(|(name, text)| Entry::parse(name, text).unwrap());
        spent(config, &entries).map(|entry| entry.id.clone())
    };
    let one = Some("epitaph-one.conf".to_string());
    assert_eq!(passed_over(CONFIG, "Epitaph-One+0-1.conf"), one);
    assert_eq!(passed_over(CONFIG, "epitaph-one+1-1.conf"), None);
    assert_eq!(passed_over(CONFIG, "epitaph-one.conf"), None);
    assert_eq!(passed_over(CONFIG, "epitaph-two+0-1.conf"), None);
    assert_eq!(
        passed_over("default epitaph-*", "epitaph-one+0-1.conf"),
        None
    );
}

#[test]
fn an_entry_names_the_system_that_it_starts() {
    let system = |options: &str| {
        let text = format!("efi /EFI/epitaph/loader.efi\noptions {options}\n");
        let entry = Entry::parse("a.conf", &text).unwrap();
        let system = entry.kernel("x86_64").unwrap().system().map(String::from);
        system
    };
    assert_eq!(system("ro epitaph.system=/a").as_deref(), Some("/a"));
    let twice = "epitaph.system=/a epitaph.system=/b -- epitaph.system=/c";
    assert_eq!(system(twice).as_deref(), Some("/b"));
    assert_eq!(system("ro -- epitaph.system=/c"), None);
    assert_eq!(system("init=/a/init ro").as_deref(), Some("/a"));
    let both = "epitaph.system=/b init=/a/init";
    assert_eq!(system(both).as_deref(), Some("/b"));
    assert_eq!(system("init=/bin/sh ro"), None);
}

#[test]
fn a_generation_with_the_same_settings_has_other_names() {
    let line = |name: &str, settings: &str| {
        format!(
            "epitaph.kernel=/{name}.elf epitaph.initramfs=/{name}.cpio epitaph.entry={name} \
             init=/{name}/init {settings} epitaph.system=/{name} panic=5"
        )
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
    let files = [("Epitaph-One+0-1.conf", EPITAPH), ("nixos-1.conf", NIXOS)];
    let started = |config| chosen(config, &files);
    assert_eq!(started("default epitaph-*").unwrap(), "epitaph-one.conf");
    let last = "default nixos-1.conf\n# default x\ndefault\tEPITAPH-ONE.conf";
    assert_eq!(started(last).unwrap(), "epitaph-one.conf");
}

#[test]
fn nothing_is_guessed() {
    let files = [
        ("epitaph-one+1.conf", EPITAPH),
        ("epitaph-two+1.conf", EPITAPH),
        ("empty.conf", "title Nothing"),
        ("epitaph-one+1.conf.new", EPITAPH),
    ];
    for config in [
        "",
        "default gone.conf",
        "default empty.conf",
        "default @saved",
        "default epitaph-*",
    ] {
        assert!(chosen(config, &files).is_err(), "{config}");
    }
}

#[test]
fn an_entry_of_an_installed_machine() {
    let entry = Entry::parse("epitaph-one+1.conf", EPITAPH).unwrap();
    assert_eq!(
        entry.kernel("x86_64"),
        Ok(Kernel {
            kernel: "/EFI/epitaph/bb-kernel.elf".into(),
            initramfs: "/EFI/epitaph/cc-initramfs.cpio".into(),
            needs_initramfs: true,
            command_line: "epitaph.kernel=/EFI/epitaph/bb-kernel.elf \
                epitaph.initramfs=/EFI/epitaph/cc-initramfs.cpio epitaph.entry=epitaph-one \
                root=/dev/vda2 epitaph.trial=300 panic=5 epitaph.kexec"
                .into(),
        })
    );
}

#[test]
fn an_entry_without_names_has_the_default_files() {
    let text = "efi \\EFI\\epitaph\\loader-aarch64.efi\noptions root=/dev/vda1\n\
        options ro -- epitaph.kernel=/x a\n";
    let kernel = Entry::parse("e.conf", text).unwrap().kernel("aarch64");
    assert_eq!(
        kernel,
        Ok(Kernel {
            kernel: "/EFI/epitaph/kernel-aarch64.elf".into(),
            initramfs: "/EFI/epitaph/initramfs-aarch64.cpio".into(),
            needs_initramfs: false,
            command_line: "root=/dev/vda1 ro epitaph.kexec -- epitaph.kernel=/x a".into(),
        })
    );
}

#[test]
fn another_system_is_refused() {
    let entry = Entry::parse("nixos-1.conf", NIXOS).unwrap();
    assert!(entry.kernel("x86_64").unwrap_err().contains("nixos-1.conf"));
    // The installed machine keeps the one to return to beside Epitaph's files.
    let kept = "linux /EFI/epitaph/aa-linux\ninitrd /EFI/epitaph/bb-initrd\noptions quiet\n";
    let entry = Entry::parse("epitaph-nixos-1.conf", kept).unwrap();
    assert!(entry.kernel("x86_64").is_err());
}
