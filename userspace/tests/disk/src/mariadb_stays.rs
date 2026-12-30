//! Has MariaDB of nixpkgs go on under one kernel after another. InnoDB writes
//! its tables, and reads much of them, through one ring of `io_uring`, and one of
//! its threads always waits there without a timeout.
//!
//! Its pool of pages is a fraction of the tables. Clients move amounts between
//! accounts all the while, and one reads all of them, so the sum has to stay 0.

use std::process::{Child, Command};

use cases::fail;
use cases::identity::{expect, must};
use disk::daemons::{
    answer, database, finish, logs, prepare, rings_of, runs, start, under_kernels, until,
};
use disk::next::say;
use disk::together::send;

const DIRECTORY: &str = "/mariadb";
const DATA: &str = "--datadir=/mariadb/data";
const SOCKET: &str = "--socket=/mariadb/socket";
const SIGTERM: u64 = 15;
const SETTINGS: [&str; 6] = [
    "--no-defaults",
    "--skip-networking",
    "--innodb-use-native-aio=ON",
    "--innodb-buffer-pool-size=8M",
    "--innodb-log-file-size=8M",
    "--innodb-io-capacity=2000",
];
const MOVERS: usize = 3;
/// Some 25 MB of accounts, and what the clients do until somebody ends them. A
/// statement alone is a transaction.
const TABLES: &str = "
create table accounts (id int primary key, amount bigint not null, filler char(200) not null);
insert into accounts select seq, 0, repeat('x', 200) from seq_1_to_100000;
create table rounds (id int primary key, count bigint not null);
insert into rounds values (0, 0), (1, 0), (2, 0), (3, 0);
delimiter //
create procedure move_on(own int)
begin
    declare amount_, from_, to_ int;
    while true do
        set amount_ = floor(rand() * 1000);
        set from_ = 1 + floor(rand() * 50000);
        set to_ = 50001 + floor(rand() * 50000);
        update accounts set amount = amount + if(id = from_, -amount_, amount_)
            where id in (from_, to_);
        update rounds set count = count + 1 where id = own;
    end while;
end //
create procedure add_up()
begin
    declare total bigint;
    while true do
        select sum(amount) into total from accounts;
        if total <> 0 then
            signal sqlstate '45000' set message_text = 'the accounts do not add up';
        end if;
        update rounds set count = count + 1 where id = 0;
    end while;
end //
";

fn main() -> ! {
    prepare(DIRECTORY);
    let mut own = MariaDb::begun();
    under_kernels("MariaDB", || own.look());
    own.end();
    finish("MariaDB went on under 6 kernels");
}

struct MariaDb {
    server: Child,
    clients: Vec<Child>,
    /// How often each client had gone round when somebody last looked.
    rounds: Vec<u64>,
    /// Who serves the clients.
    connections: String,
}

fn client(tables: &str, text: &str) -> Command {
    let mut client = database("mariadb", DIRECTORY);
    client.args(["--no-defaults", SOCKET, "--user=root", "--batch"]);
    client.args(["--skip-column-names", "-e", text, tables]);
    client
}

fn query(text: &str) -> Result<String, String> {
    Ok(answer(&mut client("test", text))?.trim().to_string())
}

impl MariaDb {
    fn begun() -> Self {
        let mut install = database("mariadb-install-db", DIRECTORY);
        install.args(["--no-defaults", DATA, "--skip-test-db"]);
        install.arg("--auth-root-authentication-method=normal");
        must(answer(&mut install), "a new database");
        let mut server = database("mariadbd", DIRECTORY);
        server.args(SETTINGS).args([DATA, SOCKET]);
        let mut server = start("mariadb", &mut server);
        until("answer of MariaDB", || {
            runs("mariadb", &mut server);
            answer(&mut client("mysql", "create database test"))
        });
        must(query(TABLES), "tables");
        expect(rings_of(&server), 1, "how many rings MariaDB has");
        let mut clients = vec![start("adds up", &mut client("test", "call add_up()"))];
        for mover in 1..=MOVERS {
            let text = format!("call move_on({mover})");
            clients.push(start(&format!("mover {mover}"), &mut client("test", &text)));
        }
        let connections = until("connection of each client", || {
            let found = Self::connections()?;
            let is_whole = found.lines().count() == clients.len();
            is_whole.then_some(found.clone()).ok_or(found)
        });
        Self {
            server,
            rounds: vec![0; clients.len()],
            clients,
            connections,
        }
    }

    fn connections() -> Result<String, String> {
        query(
            "select id from information_schema.processlist \
             where db = 'test' and id <> connection_id() order by id",
        )
    }

    fn look(&mut self) {
        runs("mariadb", &mut self.server);
        for client in &mut self.clients {
            runs("a client", client);
        }
        let connections = must(Self::connections(), "the connections");
        expect(&connections, &self.connections, "the connections");
        self.rounds = until("client that goes on", || {
            let told = query("select count from rounds order by id")?;
            let rounds: Vec<u64> = told.lines().filter_map(|it| it.parse().ok()).collect();
            let goes_on = rounds
                .iter()
                .zip(&self.rounds)
                .all(|(now, last)| now > last);
            let is_whole = rounds.len() == self.rounds.len();
            (is_whole && goes_on).then_some(rounds).ok_or(told)
        });
    }

    fn end(mut self) {
        self.look();
        for mut client in self.clients {
            send(client.id() as i32, SIGTERM);
            must(client.wait(), "a client");
        }
        send(self.server.id() as i32, SIGTERM);
        let ended = must(self.server.wait(), "the end of MariaDB");
        if !ended.success() {
            fail(format!("MariaDB ended with {ended}\n{}", logs()));
        }
        let mut check = database("innochecksum", DIRECTORY);
        check.arg("/mariadb/data/test/accounts.ibd");
        must(answer(&mut check), "what MariaDB left on the disk");
        say(&format!("the clients went round {:?} times", self.rounds));
    }
}
