//! Client changes overlay the defaults for new services. Removing a client
//! assignment reveals the default again, even after a daemon reload.

use std::collections::HashSet;

use super::bus::Error;
use super::Manager;
use crate::load::Files;
use crate::words::{self, Environment};

impl<F: Files> Manager<F> {
    pub fn service_environment(&self, defaults: &Environment) -> Environment {
        let mut env = defaults.clone();
        env.extend(
            self.client_environment
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        env
    }

    pub fn modify_environment(
        &mut self,
        unset: &[&str],
        set: &[&str],
    ) -> Result<(), (Error, String)> {
        let mut env = self.client_environment.clone();
        let mut seen = HashSet::new();
        for &item in unset {
            let (name, value) = item
                .split_once('=')
                .map_or((item, None), |(k, v)| (k, Some(v)));
            if !words::is_variable(name) || !seen.insert(item) {
                return Err((
                    Error::InvalidArgs,
                    "Invalid environment variable names or assignments".into(),
                ));
            }
            if value.is_none() || env.get(name).map(String::as_str) == value {
                env.remove(name);
            }
        }
        seen.clear();
        for &item in set {
            let Some((name, value)) = words::variable(item).filter(|(k, _)| seen.insert(*k)) else {
                return Err((Error::InvalidArgs, "Invalid environment assignments".into()));
            };
            if !reserved(name) {
                env.insert(name.into(), value.into());
            }
        }
        // Bound what successive calls can leave PID 1 copying on each fork.
        if env
            .iter()
            .map(|(k, v)| k.len() + v.len() + 2)
            .sum::<usize>()
            > 1024 * 1024
        {
            return Err((Error::LimitsExceeded, "Environment too large.".into()));
        }
        self.client_environment = env;
        Ok(())
    }
}

// systemd reserves these for communication with individual services.
fn reserved(name: &str) -> bool {
    matches!(
        name,
        "CACHE_DIRECTORY"
            | "CONFIGURATION_DIRECTORY"
            | "CPU_PRESSURE_WATCH"
            | "CPU_PRESSURE_WRITE"
            | "CREDENTIALS_DIRECTORY"
            | "EXIT_CODE"
            | "EXIT_STATUS"
            | "FDSTORE"
            | "IO_PRESSURE_WATCH"
            | "IO_PRESSURE_WRITE"
            | "INVOCATION_ID"
            | "JOURNAL_STREAM"
            | "LISTEN_FDNAMES"
            | "LISTEN_FDS"
            | "LISTEN_PID"
            | "LISTEN_PIDFDID"
            | "LOGS_DIRECTORY"
            | "LOG_NAMESPACE"
            | "MAINPID"
            | "MANAGERPID"
            | "MEMORY_PRESSURE_WATCH"
            | "MEMORY_PRESSURE_WRITE"
            | "MONITOR_EXIT_CODE"
            | "MONITOR_EXIT_STATUS"
            | "MONITOR_INVOCATION_ID"
            | "MONITOR_SERVICE_RESULT"
            | "MONITOR_UNIT"
            | "NOTIFY_SOCKET"
            | "PIDFILE"
            | "REMOTE_ADDR"
            | "REMOTE_PORT"
            | "RUNTIME_DIRECTORY"
            | "SERVICE_RESULT"
            | "STATE_DIRECTORY"
            | "SYSTEMD_EXEC_PID"
            | "TRIGGER_PATH"
            | "TRIGGER_TIMER_MONOTONIC_USEC"
            | "TRIGGER_TIMER_REALTIME_USEC"
            | "TRIGGER_UNIT"
            | "WATCHDOG_PID"
            | "WATCHDOG_USEC"
    )
}
