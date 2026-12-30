//! Two programs of node: a server that reads what it is asked for from the disk,
//! and a client that compares each answer.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Child;

use cases::identity::expect;
use disk::daemons::{database, rings_of, runs, start, until, PATIENCE};
use disk::next::say;

const PORT: u16 = 8080;
const SERVER: &str = include_str!("server.mjs");
const CLIENT: &str = include_str!("client.mjs");

pub struct Node {
    programs: [(&'static str, Child); 2],
    /// How many answers the client had when somebody last looked.
    answers: u64,
}

impl Node {
    pub fn begun() -> Self {
        let begin = |name, script| {
            let mut command = database("node", "/");
            command.args(["--input-type=module", "-e", script]);
            command.env("PORT", PORT.to_string());
            command.env("FILE", disk::RANDOM_PATH);
            (name, start(name, &mut command))
        };
        let mut server = begin("server", SERVER);
        until("answer of node", || {
            runs(server.0, &mut server.1);
            Self::answers()
        });
        let mut own = Self {
            programs: [server, begin("client", CLIENT)],
            answers: 0,
        };
        own.look();
        for (name, program) in &own.programs {
            let has_rings = rings_of(program) > 0;
            expect(has_rings, true, &format!("whether the {name} has rings"));
        }
        own
    }

    /// How many answers the client says that it had.
    fn answers() -> Result<u64, String> {
        let ask = || {
            let mut stream = TcpStream::connect(("127.0.0.1", PORT))?;
            stream.set_read_timeout(Some(PATIENCE))?;
            stream.write_all(b"GET /count HTTP/1.0\r\n\r\n")?;
            let mut told = String::new();
            stream.read_to_string(&mut told)?;
            Ok(told)
        };
        let told = ask().map_err(|why: std::io::Error| why.to_string())?;
        let count = told
            .rsplit("\r\n\r\n")
            .next()
            .and_then(|it| it.parse().ok());
        count.ok_or(told)
    }

    pub fn look(&mut self) {
        for (name, program) in &mut self.programs {
            runs(name, program);
        }
        self.answers = until("answer more of node", || {
            let count = Self::answers()?;
            let is_more = count > self.answers;
            is_more.then_some(count).ok_or(format!("still {count}"))
        });
    }

    pub fn end(mut self) {
        self.look();
        say(&format!("node had {} answers", self.answers));
    }
}
