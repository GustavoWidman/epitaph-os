//! Has PostgreSQL and node go on under one kernel after another, whose rings of
//! `io_uring` are the most common ones. PostgreSQL makes one for each process
//! that it may have, in the memory that all of them share, and reads its tables
//! through them. Each event loop of node has one by which it tells its epoll of
//! files. Both are the programs of nixpkgs.
//!
//! Clients change and read tables all the while, and one node asks another for
//! pieces of a file. Under each kernel the tables have to add up, the clients
//! have to have the connections that they had, and both have to go on.

#[path = "databases_stay/node.rs"]
mod node;
#[path = "databases_stay/postgres.rs"]
mod postgres;

use disk::daemons::{finish, prepare, under_kernels};
use node::Node;
use postgres::Postgres;

fn main() -> ! {
    prepare(postgres::DIRECTORY);
    let mut postgres = Postgres::begun();
    let mut node = Node::begun();
    under_kernels("node beside PostgreSQL", || {
        postgres.look();
        node.look();
    });
    node.end();
    postgres.end();
    finish("databases went on under 6 kernels");
}
