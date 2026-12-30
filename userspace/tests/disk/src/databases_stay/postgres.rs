//! PostgreSQL with clients that change its tables and one that reads the
//! largest of them over and over.

use std::fs;
use std::process::{Child, Command};

use cases::fail;
use cases::identity::{expect, must};
use disk::daemons::{answer, database, logs, rings_of, runs, start, until};
use disk::next::say;
use disk::together::send;

pub const DIRECTORY: &str = "/postgres";
const DATA: &str = "/postgres/data";
const SIGTERM: u64 = 15;
const SIGINT: u64 = 2;
const SCAN: &str = "select sum(abalance) from pgbench_accounts;\n";

/// It reads past the page cache and has little memory for its tables, so each
/// scan has a disk work for its rings.
const SETTINGS: [&str; 7] = [
    "io_method=io_uring",
    "debug_io_direct=data",
    "shared_buffers=4MB",
    "max_connections=20",
    "listen_addresses=",
    "log_connections=off",
    "logging_collector=off",
];

pub struct Postgres {
    server: Child,
    clients: Vec<(&'static str, Child)>,
    /// The changes that were made, when somebody last looked.
    changes: u64,
    /// The reads of the disk, likewise.
    reads: u64,
    /// Who serves the clients, once each has a connection. At first there are
    /// those by which `pgbench` looks at the tables.
    connections: Option<String>,
}

fn command(program: &str) -> Command {
    let mut command = database(program, DIRECTORY);
    command
        .env("PGHOST", DIRECTORY)
        .env("PGDATABASE", "postgres");
    command
}

fn query(text: &str) -> Result<String, String> {
    let told = answer(command("psql").args(["-XAtc", text]))?;
    Ok(told.trim().to_string())
}

impl Postgres {
    pub fn begun() -> Self {
        let args = ["--no-locale", "-E", "UTF8", "-A", "trust", "-D", DATA];
        must(answer(command("initdb").args(args)), "initdb");
        let mut server = command("postgres");
        server.args(["-D", DATA, "-k", DIRECTORY]);
        for setting in SETTINGS {
            server.args(["-c", setting]);
        }
        let mut server = start("postgres", &mut server);
        until("answer of PostgreSQL", || {
            runs("postgres", &mut server);
            query("select 1")
        });
        must(
            answer(command("pgbench").args(["-iq", "-s", "2"])),
            "tables",
        );
        let method = must(query("show io_method"), "how it reads");
        expect(method.as_str(), "io_uring", "how PostgreSQL reads");
        expect(rings_of(&server) > 0, true, "whether it has rings");

        let scan = format!("{DIRECTORY}/scan.sql");
        must(fs::write(&scan, SCAN), &scan);
        let changes = ["-n", "-c", "4", "-j", "2", "-T", "100000"];
        let scans = ["-n", "-c", "2", "-T", "100000", "-f", &scan];
        let clients = vec![
            (
                "changes",
                start("changes", command("pgbench").args(changes)),
            ),
            ("scans", start("scans", command("pgbench").args(scans))),
        ];
        Self {
            server,
            clients,
            changes: 0,
            reads: 0,
            connections: None,
        }
    }

    /// Who serves the clients, and since when.
    fn connections() -> Result<String, String> {
        query(
            "select pid, backend_start from pg_stat_activity \
             where application_name = 'pgbench' and backend_type = 'client backend' \
             order by pid",
        )
    }

    pub fn look(&mut self) {
        runs("postgres", &mut self.server);
        for (name, client) in &mut self.clients {
            runs(name, client);
        }
        // One statement sees one state of all tables.
        const SUMS: &str = "select (select count(*) from pgbench_history), \
             (select count(distinct sum) from ( \
                select sum(delta) from pgbench_history \
                union all select sum(abalance) from pgbench_accounts \
                union all select sum(tbalance) from pgbench_tellers \
                union all select sum(bbalance) from pgbench_branches))";
        self.changes = until("change more", || {
            let told = query(SUMS)?;
            let Some((count, "1")) = told.split_once('|') else {
                fail(format!("the tables do not add up: {told}\n{}", logs()));
            };
            let count = count.parse().map_err(|_| told.clone())?;
            (count > self.changes).then_some(count).ok_or(told)
        });
        // A process counts what it reads once a second.
        self.reads = until("read more", || {
            let told = query(
                "select sum(reads) from pg_stat_io \
                 where object = 'relation'",
            )?;
            let count = told.parse().map_err(|_| told.clone())?;
            (count > self.reads).then_some(count).ok_or(told)
        });
        let connections = must(Self::connections(), "the connections");
        expect(connections.lines().count(), 6, "how many connections");
        let last = self.connections.get_or_insert(connections.clone());
        expect(&connections, last, "the connections");
    }

    pub fn end(mut self) {
        self.look();
        for (name, mut client) in self.clients {
            send(client.id() as i32, SIGTERM);
            must(client.wait(), name);
        }
        send(self.server.id() as i32, SIGINT);
        let ended = must(self.server.wait(), "the end of PostgreSQL");
        if !ended.success() {
            fail(format!("PostgreSQL ended with {ended}\n{}", logs()));
        }
        let checked = answer(command("pg_checksums").args(["--check", "-D", DATA]));
        must(checked, "what PostgreSQL left on the disk");
        say(&format!(
            "PostgreSQL made {} changes and read {} times",
            self.changes, self.reads
        ));
    }
}
