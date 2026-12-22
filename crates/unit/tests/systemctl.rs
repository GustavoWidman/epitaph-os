//! What `systemctl` makes of its command line.

use unit::manager::Request;
use unit::systemctl::{self, Call};

fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_string).collect()
}

#[test]
fn the_names_of_a_reload_or_try_restart_are_one_request() {
    for verb in [
        "try-reload-or-restart",
        "reload-or-try-restart",
        "force-reload",
        "condreload",
    ] {
        let Ok(Call::Jobs { request, .. }) = systemctl::parse(&words(&format!("{verb} a"))) else {
            panic!("{verb}");
        };
        assert_eq!(request, Request::ReloadOrTryRestart);
    }
}
