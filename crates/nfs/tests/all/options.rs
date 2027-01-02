use crate::common;

use abi::Errno;
use common::Noise;
use nfs::options::{
    names, split_source, Ages, Agreed, ListAttributes, LocalLock, NameCache, Options, Recovery,
    Security, Why,
};

fn parse(text: &str) -> Options {
    Options::parse(text.as_bytes()).unwrap_or_else(|refusal| panic!("{text}: {refusal:?}"))
}

#[track_caller]
fn refused(text: &str, why: Why, option: &str) {
    let refusal = Options::parse(text.as_bytes()).expect_err(text);
    assert_eq!((refusal.why, refusal.option.as_str()), (why, option));
}

/// What `mount.nfs4 -o ro server:/export` hands to the kernel.
#[test]
fn what_mount_passes() {
    let options = parse("vers=4.2,addr=192.0.2.1,clientaddr=192.0.2.2");
    assert_eq!(options.minor, Some(2));
    assert_eq!(options.address, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(options.port, 2049);
    let agreed = Agreed {
        minor: 2,
        read_size: 262144,
        write_size: 131072,
        most_name: 255,
    };
    assert_eq!(
        options.show(&agreed),
        ",vers=4.2,rsize=262144,wsize=131072,namlen=255,hard,proto=tcp,timeo=600,retrans=2,\
         sec=sys,clientaddr=192.0.2.2,local_lock=none,addr=192.0.2.1"
    );
}

#[test]
fn versions() {
    assert_eq!(parse("").minor, None);
    assert_eq!(parse("nfsvers=4.1").minor, Some(1));
    assert_eq!(parse("vers=4,minorversion=1").minor, Some(1));
    assert_eq!(parse("minorversion=2,vers=4").minor, Some(2));
    refused("vers=4", Why::Version, "vers=4.0");
    refused("vers=4.0", Why::Version, "vers=4.0");
    refused("vers=3", Why::Version, "vers=3");
    refused("vers=2", Why::Version, "vers=2");
    refused("vers=4.3", Why::BadValue, "vers=4.3");
    refused("vers=5", Why::BadValue, "vers=5.0");
    refused("vers=four", Why::BadValue, "vers=four");
    let errno = |text: &str| Options::parse(text.as_bytes()).unwrap_err().errno();
    assert_eq!(errno("vers=3"), Errno::EPROTONOSUPPORT);
    assert_eq!(errno("vers=4.3"), Errno::EINVAL);
}

#[test]
fn how_long_a_request_waits() {
    let options = parse("");
    assert_eq!(options.recovery, Recovery::Hard);
    assert_eq!((options.patience, options.retries), (600, 2));
    let options = parse("soft,timeo=50,retrans=1");
    assert_eq!(options.recovery, Recovery::Soft);
    assert_eq!((options.patience, options.retries), (50, 1));
    assert_eq!(parse("softerr").recovery, Recovery::SoftError);
    assert_eq!(parse("soft,hard").recovery, Recovery::Hard);
    assert_eq!(parse("timeo=5000").patience, 5000);
    // Ten minutes.
    assert_eq!(parse("timeo=6001").patience, 6000);
    refused("timeo=0", Why::BadValue, "timeo=0");
}

/// The rounding that nfs(5) describes.
#[test]
fn sizes() {
    for (asked, size) in [
        ("0", None),
        ("1", Some(4096)),
        ("1023", Some(4096)),
        ("1024", Some(1024)),
        ("3000", Some(2048)),
        ("4095", Some(2048)),
        ("4096", Some(4096)),
        ("10000", Some(8192)),
        ("1048576", Some(1048576)),
        ("4294967295", Some(1048576)),
    ] {
        let options = parse(&format!("rsize={asked},wsize={asked}"));
        assert_eq!(
            (options.read_size, options.write_size),
            (size, size),
            "{asked}"
        );
    }
    for bad in [
        "rsize=",
        "rsize=-1",
        "rsize=+1",
        "rsize=4294967296",
        "rsize=4k",
    ] {
        refused(bad, Why::BadValue, bad);
    }
    refused("rsize", Why::Unknown, "rsize");
}

#[test]
fn caches() {
    let ages = |least, most| Ages { least, most };
    let options = parse("acregmin=1,acregmax=2,acdirmin=3,acdirmax=4,nocto,nosharecache");
    assert_eq!(options.file_ages, ages(1, 2));
    assert_eq!(options.directory_ages, ages(3, 4));
    assert!(options.caches_attributes && !options.close_to_open && !options.shares_cache);
    let none = (ages(0, 0), ages(0, 0));
    for text in ["actimeo=0", "noac", "noac,acregmax=5"] {
        let options = parse(text);
        assert_eq!((options.file_ages, options.directory_ages), none, "{text}");
    }
    assert_eq!(parse("acregmin=61").file_ages, ages(61, 60));
    assert_eq!(parse("lookupcache=pos").names, NameCache::Positive);
    assert_eq!(parse("lookupcache=none").names, NameCache::None);
    refused("lookupcache=some", Why::BadValue, "lookupcache=some");
    assert_eq!(parse("rdirplus=force").list, ListAttributes::Always);
    assert_eq!(parse("nordirplus").list, ListAttributes::Never);
}

#[test]
fn locks_and_names() {
    // For `flock` and for `fcntl`.
    for (value, is_local) in [
        ("none", [false, false]),
        ("flock", [true, false]),
        ("posix", [false, true]),
        ("all", [true, true]),
    ] {
        let option = format!("local_lock={value}");
        let options = parse(&option);
        assert_eq!(
            [true, false].map(|whole| options.local_lock.has(whole)),
            is_local
        );
        let agreed = Agreed {
            minor: 2,
            read_size: 4096,
            write_size: 4096,
            most_name: 255,
        };
        assert!(options.show(&agreed).ends_with(&option));
    }
    assert_eq!(parse("").local_lock, LocalLock::None);
    refused("local_lock=some", Why::BadValue, "local_lock=some");
    assert_eq!(parse("sec=sys").security, Security::Sys);
    assert_eq!(parse("sec=krb5p:none:sys").security, Security::None);
    refused("sec=krb5", Why::Unsupported, "sec=krb5");
    refused("sec=secret", Why::BadValue, "sec=secret");
}

#[test]
fn addresses() {
    let options = parse("addr=fe80::1%eth0,port=20049,noresvport,proto=tcp6");
    assert_eq!(options.address, Some("fe80::1".parse().unwrap()));
    assert_eq!(options.scope.as_deref(), Some("eth0"));
    assert_eq!(options.port, 20049);
    assert!(!options.reserved_port);
    let agreed = Agreed {
        minor: 1,
        read_size: 4096,
        write_size: 4096,
        most_name: 255,
    };
    let shown = options.show(&agreed);
    assert!(
        shown.contains(",noresvport,proto=tcp6,port=20049,"),
        "{shown}"
    );
    assert!(shown.ends_with(",addr=fe80::1%eth0"), "{shown}");
    for bad in [
        "addr=server",
        "addr=192.0.2.1%eth0",
        "addr=fe80::1%",
        "port=65536",
    ] {
        refused(bad, Why::BadValue, bad);
    }
    refused("proto=tcp6,addr=192.0.2.1", Why::BadValue, "proto=tcp6");
}

/// The next kernel mounts with what this one shows, and nothing gets lost.
#[test]
fn what_is_shown_means_the_same() {
    let agreed = Agreed {
        minor: 2,
        read_size: 65536,
        write_size: 4096,
        most_name: 143,
    };
    let of_agreed = "vers=4.2,rsize=65536,wsize=4096";
    for text in [
        "addr=192.0.2.1,clientaddr=192.0.2.2",
        "addr=fe80::1%eth0,port=20049,noresvport,soft,timeo=7,retrans=0",
        "addr=2001:db8::1,softerr,noac,nocto,lookupcache=none,nordirplus",
        "addr=192.0.2.1,acregmin=1,acregmax=2,acdirmin=0,acdirmax=9",
        "addr=192.0.2.1,rdirplus=force,lookupcache=pos,nosharecache,sec=none",
        "addr=192.0.2.1,local_lock=flock",
        "addr=192.0.2.1,local_lock=posix",
        "addr=192.0.2.1,local_lock=all",
    ] {
        let shown = parse(text).show(&agreed);
        assert_eq!(parse(&shown), parse(&format!("{text},{of_agreed}")));
    }
}

/// None of these is taken without a word.
#[test]
fn what_the_client_does_not_do_is_refused_by_name() {
    for option in [
        "nconnect=4",
        "proto=udp",
        "proto=rdma",
        "udp",
        "rdma",
        "xprtsec=tls",
        "fsc",
        "softreval",
        "trunkdiscovery",
        "bsize=4096",
        "write=eager",
        "posix",
    ] {
        refused(&format!("hard,{option}"), Why::Unsupported, option);
        // It is known, so this does not help.
        refused(&format!("sloppy,{option}"), Why::Unsupported, option);
    }
    refused("nconnect=17", Why::BadValue, "nconnect=17");
    refused("color=red", Why::Unknown, "color=red");
    refused("red", Why::Unknown, "red");
    parse("color=red,sloppy,red");
    parse("bg,retry=1,nolock,intr,nconnect=1,max_connect=2,xprtsec=none,nofsc,,");
    parse("namlen=255,mountport=1,mountaddr=192.0.2.1,write=lazy,noposix");
}

#[test]
fn limits() {
    let limit = |text| {
        let options = parse(text);
        (options.limit(), options.recovery.error())
    };
    let seconds = |seconds: u64| Some(seconds * 1_000_000_000);
    assert_eq!(limit("timeo=60,retrans=3"), (None, None));
    let (soft, softerr) = (Some(Errno::EIO), Some(Errno::ETIMEDOUT));
    assert_eq!(limit("soft,timeo=60,retrans=3"), (seconds(24), soft));
    assert_eq!(limit("softerr,timeo=100,retrans=0"), (seconds(10), softerr));
    assert_eq!(limit("soft"), (seconds(180), soft));
    for text in [
        "soft,timeo=3000,retrans=2",
        "soft,timeo=100,retrans=80",
        "soft,timeo=6000,retrans=4294967295",
    ] {
        assert_eq!(limit(text), (seconds(600), soft), "{text}");
    }
}

#[test]
fn sources() {
    let split = |source: &'static str| {
        let (server, path) = split_source(source.as_bytes())?;
        let text = |bytes| core::str::from_utf8(bytes).unwrap();
        Some((text(server), text(path)))
    };
    assert_eq!(split("server:/a/b"), Some(("server", "/a/b")));
    assert_eq!(split("server:/a:b"), Some(("server", "/a:b")));
    assert_eq!(split("[fe80::1%eth0]:/"), Some(("fe80::1%eth0", "/")));
    assert_eq!(split("server:"), Some(("server", "")));
    assert_eq!(split("server:a"), Some(("server", "a")));
    assert_eq!(split(":/a"), Some(("", "/a")));
    for bad in ["", "server", "[::1:/a", "[::1]/a"] {
        assert_eq!(split(bad), None, "{bad}");
    }
    let all: Vec<&[u8]> = names(b"//a/./b/").collect();
    assert_eq!(all, [b"a", b"b"]);
    assert_eq!(names(b"/").count(), 0);
}

#[test]
fn noise_never_panics() {
    let mut noise = Noise::new(1);
    let parts = [
        "vers=", "4.", "addr=", "::1", "%", "rsize=", "timeo=", "sec=", "sys", ":", "0x", ",", "=",
        "é", "7", "[", "]:/", "sloppy",
    ];
    for _ in 0..20_000 {
        let mut text = String::new();
        for _ in 0..noise.below(7) {
            text += parts[noise.below(parts.len())];
        }
        let _ = Options::parse(text.as_bytes());
        let _ = split_source(text.as_bytes());
        let _ = Options::parse(&noise.bytes(24));
    }
}
