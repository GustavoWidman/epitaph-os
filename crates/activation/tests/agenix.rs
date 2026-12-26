//! agenix's secrets, decrypted by `agenix-decrypt` from files the age
//! library made here, and by a stand-in for `age` for what it leaves.

use activation::agenix::Agenix;
use age::armor::{ArmoredWriter, Format};
use age::secrecy::ExposeSecret;
use serde_json::json;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const HELPER: &str = env!("CARGO_BIN_EXE_agenix-decrypt");

// Records each call and copies its input, as if it held an identity for
// any file but those of the age library's identities, which it fails as
// age does when no identity matches.
const AGE: &str = r#"#!/bin/sh
echo "$*" >> "${0%/*}/calls"
while [ $# -gt 1 ]; do
    [ "$1" = -o ] && { out=$2; shift; }
    shift
done
case $(head -c 18 "$1") in
    age-encryption.org|"-----BEGIN AGE ENC")
        echo "age: error: no identity matched any of the recipients" >&2; exit 1 ;;
esac
[ -f "$out" ] && [ ! -w "$out" ] || exit 2
chmod u+w "$out" && cat "$1" > "$out"
"#;

fn seal(recipient: &dyn age::Recipient, plaintext: &[u8], armor: bool) -> Vec<u8> {
    let format = if armor {
        Format::AsciiArmor
    } else {
        Format::Binary
    };
    let mut sealed = Vec::new();
    let output = ArmoredWriter::wrap_output(&mut sealed, format).unwrap();
    let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient)).unwrap();
    let mut writer = encryptor.wrap_output(output).unwrap();
    writer.write_all(plaintext).unwrap();
    writer.finish().and_then(|armor| armor.finish()).unwrap();
    sealed
}

/// Makes a program of `text` at `path`. Another process writes it: a file that is
/// open here for writing is open in whatever another test starts just then, and
/// nobody can run it for as long.
fn script(path: &Path, text: &str) {
    const WRITE: &str = r#"printf %s "$2" > "$1" && chmod 755 "$1""#;
    let mut writer = Command::new("sh");
    writer.args(["-c", WRITE, "sh"]).arg(path).arg(text);
    assert!(writer.status().unwrap().success());
}

struct Machine {
    root: PathBuf,
    uid: u32,
    gid: u32,
}

impl Machine {
    fn new(name: &str) -> Machine {
        let root = std::env::temp_dir().join(format!("agenix-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("keys")).unwrap();
        fs::create_dir_all(root.join("secrets")).unwrap();
        script(&root.join("age"), AGE);
        let meta = root.metadata().unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        Machine { root, uid, gid }
    }

    fn identity(&self, name: &str, contents: &str) {
        fs::write(self.root.join("keys").join(name), contents).unwrap();
    }

    fn secret(&self, name: &str, contents: &[u8]) {
        fs::write(self.root.join(format!("secrets/{name}.age")), contents).unwrap();
    }

    /// Install `secrets` with `identities` and `helper`. Returns the
    /// problems and the files the stand-in for age was given.
    fn install(
        &self,
        identities: &[&str],
        secrets: &[&str],
        helper: &Path,
    ) -> (Vec<String>, Vec<String>) {
        self.install_creating(identities, &[], secrets, helper)
    }

    /// `install`, with `created` among the identities to create, each with
    /// its public key beside it.
    fn install_creating(
        &self,
        identities: &[&str],
        created: &[&str],
        secrets: &[&str],
        helper: &Path,
    ) -> (Vec<String>, Vec<String>) {
        let secrets: Vec<_> = secrets
            .iter()
            .map(|name| {
                json!({"name": name, "file": self.root.join(format!("secrets/{name}.age")),
                       "path": format!("/etc/secrets/{name}"), "symlink": true,
                       "mode": 0o440, "uid": self.uid, "gid": self.gid})
            })
            .collect();
        let identities: Vec<_> = identities.iter().map(|i| format!("/keys/{i}")).collect();
        let mut agenix = json!({
            "mount": {"device": "none", "mountPoint": "/run/agenix.d", "fsType": "tmpfs",
                      "options": []},
            "age": self.root.join("age"), "identities": identities,
            "secretsDir": "/run/agenix", "locale": "C.UTF-8", "keys": self.gid,
            "secrets": secrets,
        });
        if !created.is_empty() {
            let created: Vec<_> = created
                .iter()
                .map(|c| json!({"path": format!("/keys/{c}"), "publicKey": format!("/keys/{c}.pub")}))
                .collect();
            agenix["createIdentities"] = json!(created);
        }
        let agenix: Agenix = serde_json::from_value(agenix).unwrap();
        let _ = fs::remove_file(self.root.join("calls"));
        let mut problems = Vec::new();
        agenix.install(&self.root, 3, helper, |_| Ok(()), &mut problems);
        let calls = fs::read_to_string(self.root.join("calls")).unwrap_or_default();
        // The processes run at once, so their order varies.
        let mut files: Vec<String> = calls
            .lines()
            .map(|line| {
                let file = line.rsplit('/').next().unwrap();
                file.trim_end_matches(".age").to_owned()
            })
            .collect();
        files.sort();
        (problems, files)
    }

    /// The installed secret, which its link names.
    fn read(&self, name: &str) -> Vec<u8> {
        let link = fs::read_link(self.root.join(format!("etc/secrets/{name}"))).unwrap();
        assert_eq!(link, Path::new("/run/agenix").join(name));
        let generation = fs::read_link(self.root.join("run/agenix")).unwrap();
        let file = self
            .root
            .join(generation.strip_prefix("/").unwrap())
            .join(name);
        assert_eq!(file.metadata().unwrap().mode() & 0o7777, 0o440, "{name}");
        fs::read(file).unwrap()
    }

    /// Like agenix, a failed secret leaves only a dangling link.
    fn absent(&self, name: &str) {
        let generation = fs::read_link(self.root.join("run/agenix")).unwrap();
        let generation = self.root.join(generation.strip_prefix("/").unwrap());
        assert!(!generation.join(name).exists(), "{name}");
        let link = self.root.join(format!("etc/secrets/{name}"));
        assert!(fs::symlink_metadata(link).is_ok(), "{name}");
    }

    fn no_leftovers(&self) {
        let generation = fs::read_link(self.root.join("run/agenix")).unwrap();
        let generation = self.root.join(generation.strip_prefix("/").unwrap());
        for entry in fs::read_dir(generation).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().ends_with(".tmp"), "{name:?}");
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn identity_file(identity: &str) -> String {
    format!("# created: today\n{identity}\n")
}

/// agenix still encrypts to classic keys, among them SSH host keys.
#[allow(deprecated)]
fn classic() -> age::x25519::Identity {
    age::x25519::Identity::generate()
}

#[test]
fn native_identities() {
    let machine = Machine::new("native");
    let classic = classic();
    let pq = age::pq::Identity::generate();
    let stranger = age::pq::Identity::generate();
    machine.identity(
        "classic",
        &identity_file(classic.to_string().expose_secret()),
    );
    machine.identity("pq", &identity_file(pq.to_string().expose_secret()));
    machine.identity("empty", "");
    let large: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let plain: [(&str, &dyn age::Recipient, &[u8], bool); 5] = [
        ("classic", &classic.to_public(), b"classic secret", false),
        ("armored", &classic.to_public(), b"armored secret", true),
        ("pq", &pq.to_public(), b"pq secret", false),
        ("pqarmored", &pq.to_public(), b"pq armored secret", true),
        ("large", &pq.to_public(), &large, false),
    ];
    for (name, recipient, plaintext, armor) in plain {
        machine.secret(name, &seal(recipient, plaintext, armor));
    }
    machine.secret("stranger", &seal(&stranger.to_public(), b"not ours", false));
    // Damage the last chunk, so that decryption fails part way through.
    let mut corrupt = seal(&pq.to_public(), &large, false);
    *corrupt.last_mut().unwrap() ^= 1;
    machine.secret("corrupt", &corrupt);

    let names = [
        "classic",
        "armored",
        "pq",
        "pqarmored",
        "large",
        "stranger",
        "corrupt",
        "missing",
    ];
    let helper = Path::new(HELPER);
    let (problems, calls) = machine.install(&["empty", "classic", "pq"], &names, helper);
    assert!(calls.is_empty(), "age ran for {calls:?}");
    assert_eq!(problems.len(), 3, "{problems:?}");
    assert!(problems[0].ends_with("missing.age does not exist"));
    assert_eq!(
        problems[1],
        "agenix: cannot decrypt stranger: No matching keys found"
    );
    assert!(problems[2].starts_with("agenix: cannot decrypt corrupt: "));
    for (name, _, plaintext, _) in plain {
        assert_eq!(machine.read(name), plaintext, "{name}");
    }
    for name in ["stranger", "corrupt", "missing"] {
        machine.absent(name);
    }
    machine.no_leftovers();

    // Without the helper, age decrypts them all.
    let (problems, calls) = machine.install(
        &["classic"],
        &["classic", "pq"],
        &machine.root.join("agenix-decrypt"),
    );
    assert_eq!(calls, ["classic", "pq"]);
    assert_eq!(problems.len(), 2, "{problems:?}");
    machine.absent("pq");
}

#[test]
fn ssh_identity() {
    let machine = Machine::new("ssh");
    let classic = classic();
    machine.identity(
        "classic",
        &identity_file(classic.to_string().expose_secret()),
    );
    machine.identity("ssh", "-----BEGIN OPENSSH PRIVATE KEY-----\n");
    machine.secret(
        "classic",
        &seal(&classic.to_public(), b"classic secret", true),
    );
    // Only the SSH key opens this one, which only age reads.
    machine.secret("ssh", b"ssh secret");

    let helper = Path::new(HELPER);
    let (problems, calls) = machine.install(&["classic", "ssh"], &["classic", "ssh"], helper);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(calls, ["ssh"]);
    assert_eq!(machine.read("classic"), b"classic secret");
    assert_eq!(machine.read("ssh"), b"ssh secret");
    machine.no_leftovers();
}

#[test]
fn no_identity_opens() {
    let machine = Machine::new("none");
    let classic = classic();
    let stranger = age::pq::Identity::generate();
    machine.identity(
        "classic",
        &identity_file(classic.to_string().expose_secret()),
    );
    machine.identity("ssh", "-----BEGIN OPENSSH PRIVATE KEY-----\n");
    machine.secret(
        "classic",
        &seal(&classic.to_public(), b"classic secret", false),
    );
    machine.secret("stranger", &seal(&stranger.to_public(), b"not ours", false));
    let mut corrupt = seal(&classic.to_public(), b"corrupt secret", false);
    *corrupt.last_mut().unwrap() ^= 1;
    machine.secret("corrupt", &corrupt);

    let helper = Path::new(HELPER);
    let names = ["classic", "stranger", "corrupt"];
    let (problems, calls) = machine.install(&["classic", "ssh"], &names, helper);
    // age, with every identity, says why it failed.
    assert_eq!(calls, ["corrupt", "stranger"]);
    let failed = |name| {
        format!(
            "agenix: cannot decrypt {name}: age exit status: 1: \
             age: error: no identity matched any of the recipients"
        )
    };
    assert_eq!(problems, [failed("stranger"), failed("corrupt")]);
    assert_eq!(machine.read("classic"), b"classic secret");
    machine.absent("stranger");
    machine.absent("corrupt");
    machine.no_leftovers();

    // A helper that fails leaves everything to age.
    let broken = machine.root.join("broken");
    script(&broken, "#!/bin/sh\necho broken >&2\nexit 3\n");
    let (problems, calls) = machine.install(&["classic"], &["classic"], &broken);
    assert_eq!(calls, ["classic"]);
    assert_eq!(problems.len(), 2, "{problems:?}");
    let ending = "broken exit status: 3: broken";
    assert!(problems[0].ends_with(ending), "{problems:?}");
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// The identity in `key`, checked to be in the format of `age-keygen -pq`,
/// with `public` holding its recipient.
fn created_identity(key: &Path, public: &Path) -> age::pq::Identity {
    let contents = fs::read_to_string(key).unwrap();
    let lines: Vec<&str> = contents.lines().collect();
    assert!(contents.ends_with('\n'));
    assert_eq!(lines.len(), 3, "{} lines", lines.len());
    let created = lines[0].strip_prefix("# created: ").unwrap();
    assert_eq!(created.len(), "2026-01-01T00:00:00Z".len());
    assert!(created.ends_with('Z'));
    assert_eq!(&created[4..5], "-");
    assert_eq!(&created[10..11], "T");
    let identity: age::pq::Identity = lines[2].parse().unwrap();
    assert!(lines[2].starts_with("AGE-SECRET-KEY-PQ-1"));
    let recipient = identity.to_public().to_string();
    assert_eq!(lines[1], format!("# public key: {recipient}"));
    assert_eq!(
        fs::read_to_string(public).unwrap(),
        format!("{recipient}\n")
    );
    // age takes the public key file as a recipient.
    let parsed: age::pq::Recipient = fs::read_to_string(public).unwrap().trim().parse().unwrap();
    assert_eq!(parsed.to_string(), recipient);
    assert_eq!((mode(key), mode(public)), (0o400, 0o444));
    identity
}

#[test]
fn creates_a_missing_identity() {
    let machine = Machine::new("create");
    let key = machine.root.join("keys/own/host_key");
    let public = machine.root.join("keys/own/host_key.pub");
    machine.secret("plain", b"plain secret");

    // age makes no identities.
    let missing = machine.root.join("agenix-decrypt");
    let (problems, calls) =
        machine.install_creating(&["own/host_key"], &["own/host_key"], &["plain"], &missing);
    assert_eq!(
        problems,
        [
            format!(
                "agenix: cannot create identities without {}",
                missing.display()
            ),
            "agenix: no readable identities found".into(),
        ]
    );
    assert_eq!(calls, ["plain"]);
    assert!(!machine.root.join("keys/own").exists());

    let helper = Path::new(HELPER);
    let (problems, calls) =
        machine.install_creating(&["own/host_key"], &["own/host_key"], &[], helper);
    assert!(problems.is_empty(), "{problems:?}");
    assert!(calls.is_empty(), "age ran for {calls:?}");
    assert_eq!(mode(&machine.root.join("keys/own")), 0o755);
    let identity = created_identity(&key, &public);
    let mut names: Vec<_> = fs::read_dir(machine.root.join("keys/own"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["host_key", "host_key.pub"]);

    // The next boot decrypts with it.
    machine.secret("own", &seal(&identity.to_public(), b"own secret", false));
    let (problems, calls) =
        machine.install_creating(&["own/host_key"], &["own/host_key"], &["own"], helper);
    assert!(
        problems.is_empty() && calls.is_empty(),
        "{problems:?} {calls:?}"
    );
    assert_eq!(machine.read("own"), b"own secret");
    machine.no_leftovers();
}

#[test]
fn replaces_an_empty_identity() {
    let machine = Machine::new("empty-key");
    let key = machine.root.join("keys/host_key");
    let public = machine.root.join("keys/host_key.pub");
    fs::write(&key, "").unwrap();
    let helper = Path::new(HELPER);
    let (problems, _) = machine.install_creating(&["host_key"], &["host_key"], &[], helper);
    assert!(problems.is_empty(), "{problems:?}");
    created_identity(&key, &public);
}

#[test]
fn keeps_an_existing_identity() {
    let machine = Machine::new("existing");
    let key = machine.root.join("keys/host_key");
    let public = machine.root.join("keys/host_key.pub");
    let identity = age::pq::Identity::generate();
    let recipient = format!("{}\n", identity.to_public());
    let contents = format!(
        "# created: 2020-01-01T00:00:00+01:00\n# public key: {}\n{}\n",
        identity.to_public(),
        identity.to_string().expose_secret()
    );
    fs::write(&key, &contents).unwrap();
    fs::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();
    let inode = |path: &Path| fs::metadata(path).unwrap().ino();
    let before = inode(&key);
    machine.secret("own", &seal(&identity.to_public(), b"own secret", true));
    let helper = Path::new(HELPER);
    let install = || {
        let (problems, calls) =
            machine.install_creating(&["host_key"], &["host_key"], &["own"], helper);
        assert!(
            problems.is_empty() && calls.is_empty(),
            "{problems:?} {calls:?}"
        );
        assert_eq!(machine.read("own"), b"own secret");
        assert_eq!(fs::read_to_string(&key).unwrap(), contents);
        assert_eq!((inode(&key), mode(&key)), (before, 0o600));
        assert_eq!(fs::read_to_string(&public).unwrap(), recipient);
        assert_eq!(mode(&public), 0o444);
    };
    // A missing public key is written.
    install();
    // A right one stays as it is.
    let written = inode(&public);
    install();
    assert_eq!(inode(&public), written);
    // A wrong one is replaced.
    fs::remove_file(&public).unwrap();
    fs::write(&public, "age1pq1wrong\n").unwrap();
    install();
    machine.no_leftovers();
}

/// The helper reads the public key once the key is in place. Here that is
/// a FIFO, which holds it there while the test seals a secret to the new
/// recipient: the helper decrypts that secret with the key it just made.
#[test]
fn decrypts_with_a_new_identity() {
    let machine = Machine::new("new");
    let key = machine.root.join("keys/host_key");
    let public = machine.root.join("keys/host_key.pub");
    let made = Command::new("mkfifo").arg(&public).status().unwrap();
    assert!(made.success());
    machine.secret("fresh", b"placeholder");
    let sealed = machine.root.join("secrets/fresh.age");
    let sealer = {
        let (key, public, sealed) = (key.clone(), public.clone(), sealed.clone());
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            while !key.exists() {
                assert!(started.elapsed().as_secs() < 60, "no key appeared");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let contents = fs::read_to_string(&key).unwrap();
            let identity: age::pq::Identity = contents.lines().nth(2).unwrap().parse().unwrap();
            let temporary = sealed.with_extension("new");
            fs::write(
                &temporary,
                seal(&identity.to_public(), b"fresh secret", false),
            )
            .unwrap();
            fs::rename(&temporary, &sealed).unwrap();
            // Opening blocks until the helper reads.
            fs::write(&public, "stale\n").unwrap();
        })
    };
    let helper = Path::new(HELPER);
    let (problems, calls) =
        machine.install_creating(&["host_key"], &["host_key"], &["fresh"], helper);
    sealer.join().unwrap();
    assert!(
        problems.is_empty() && calls.is_empty(),
        "{problems:?} {calls:?}"
    );
    assert_eq!(machine.read("fresh"), b"fresh secret");
    created_identity(&key, &public);
    machine.no_leftovers();
}

#[test]
fn unwritable_directory() {
    let machine = Machine::new("locked");
    let locked = machine.root.join("keys/locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, Permissions::from_mode(0o555)).unwrap();
    let classic = classic();
    machine.identity(
        "classic",
        &identity_file(classic.to_string().expose_secret()),
    );
    machine.secret(
        "classic",
        &seal(&classic.to_public(), b"classic secret", false),
    );
    let helper = Path::new(HELPER);
    let (problems, calls) = machine.install_creating(
        &["locked/host_key", "classic"],
        &["locked/host_key"],
        &["classic"],
        helper,
    );
    fs::set_permissions(&locked, Permissions::from_mode(0o755)).unwrap();
    assert!(calls.is_empty(), "age ran for {calls:?}");
    let key = locked.join("host_key");
    assert_eq!(problems.len(), 1, "{problems:?}");
    let expected = format!("agenix: cannot create {}: ", key.display());
    assert!(problems[0].starts_with(&expected), "{problems:?}");
    assert!(!problems[0].contains("AGE-SECRET-KEY"));
    assert_eq!(fs::read_dir(&locked).unwrap().count(), 0);
    assert_eq!(machine.read("classic"), b"classic secret");
    machine.no_leftovers();
}

/// A key that holds no identity is reported by line, never by content.
#[test]
fn unreadable_identity() {
    let machine = Machine::new("garbage");
    let key = machine.root.join("keys/host_key");
    fs::write(&key, "AGE-SECRET-KEY-PQ-1NOTAKEY\n").unwrap();
    let helper = Path::new(HELPER);
    let (problems, _) = machine.install_creating(&["host_key"], &["host_key"], &[], helper);
    assert_eq!(
        problems,
        [
            format!(
                "agenix: cannot read {}: identity file contains non-identity data on line 1",
                key.display()
            ),
            "agenix: no readable identities found".into(),
        ]
    );
    assert!(!machine.root.join("keys/host_key.pub").exists());
}
