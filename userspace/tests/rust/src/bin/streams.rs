//! Repeat with `streams SEED SECONDS`. Each round has clients in this runtime
//! and a second copy of this executable running the other runtime.
use std::env;
use std::net::SocketAddr;
use std::process::Command;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::task::JoinSet;

const CLIENTS: u64 = 24;

struct Random(u64);

impl Random {
    fn next(&mut self) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 24) as usize
    }
}

fn message(seed: u64) -> Vec<u8> {
    let mut rng = Random(seed);
    let length = rng.next() % if seed % 12 == 0 { 1024 * 1024 } else { 32768 };
    let mut bytes = vec![0; length];
    for part in bytes.chunks_mut(8) {
        part.copy_from_slice(&rng.next().to_le_bytes()[..part.len()]);
    }
    bytes
}

async fn write(stream: &mut TcpStream, bytes: &[u8], rng: &mut Random) {
    let mut rest = bytes;
    while !rest.is_empty() {
        let size = (rng.next() % 65536 + 1).min(rest.len());
        stream.write_all(&rest[..size]).await.unwrap();
        rest = &rest[size..];
    }
}

async fn check(stream: &mut TcpStream, seed: u64, bytes: &[u8], rng: &mut Random) {
    let mut buf = vec![0; 32768];
    let mut offset = 0;
    loop {
        if seed % 5 == 0 {
            tokio::task::yield_now().await;
        }
        let size = 1 + rng.next() % buf.len();
        let n = stream.read(&mut buf[..size]).await.unwrap();
        if n == 0 {
            assert_eq!(offset, bytes.len(), "short stream seed {seed}");
            return;
        }
        assert!(
            bytes.get(offset..offset + n) == Some(&buf[..n]),
            "seed {seed} at {offset}"
        );
        offset += n;
    }
}

async fn client(addr: SocketAddr, seed: u64) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let bytes = message(seed);
    let mut rng = Random(!seed);
    stream.write_u64(seed).await.unwrap();
    write(&mut stream, &bytes, &mut rng).await;
    if seed % 7 != 0 {
        stream.shutdown().await.unwrap();
        check(&mut stream, seed, &bytes, &mut rng).await;
    }
}

async fn server(mut stream: TcpStream) {
    let seed = stream.read_u64().await.unwrap();
    let bytes = message(seed);
    let mut rng = Random(seed.rotate_left(19));
    check(&mut stream, seed, &bytes, &mut rng).await;
    if seed % 7 != 0 {
        write(&mut stream, &bytes, &mut rng).await;
        if seed % 3 != 0 {
            stream.shutdown().await.unwrap();
        }
    }
}

async fn round(seed: u64, remote: Option<SocketAddr>) {
    let mut tasks = JoinSet::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = remote.unwrap_or_else(|| listener.local_addr().unwrap());
    let mut child = remote.is_none().then(|| {
        Command::new(env::current_exe().unwrap())
            .arg(seed.wrapping_add(CLIENTS).to_string())
            .arg("0")
            .arg(addr.to_string())
            .spawn()
            .unwrap()
    });
    for i in 0..CLIENTS {
        tasks.spawn(client(addr, seed.wrapping_add(i)));
    }
    if remote.is_none() {
        for _ in 0..2 * CLIENTS {
            tasks.spawn(server(listener.accept().await.unwrap().0));
        }
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    if let Some(child) = &mut child {
        assert!(child.wait().unwrap().success());
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let mut seed = args.next().map_or(2367, |s| s.parse::<u64>().unwrap());
    let duration = Duration::from_secs(args.next().map_or(0, |s| s.parse().unwrap()));
    let remote = args.next().map(|s| s.parse().unwrap());
    let start = Instant::now();
    let mut rounds = 0;
    loop {
        let multi = (seed % 2 == 0) ^ remote.is_some();
        let mut builder = if multi {
            let mut b = Builder::new_multi_thread();
            b.worker_threads(3);
            b
        } else {
            Builder::new_current_thread()
        };
        if remote.is_none() && rounds % 100 == 0 {
            println!(
                "streams seed {seed} round {rounds} elapsed {:?}",
                start.elapsed()
            );
        }
        builder
            .enable_io()
            .build()
            .unwrap()
            .block_on(round(seed, remote));
        rounds += 1;
        if remote.is_some() || (rounds >= 2 && start.elapsed() >= duration) {
            break;
        }
        // Bound connection churn while TIME_WAIT sockets from earlier
        // rounds remain in the guest's TCP table.
        if !duration.is_zero() {
            std::thread::sleep(Duration::from_millis(200));
        }
        seed = seed.wrapping_add(2 * CLIENTS + 1);
    }
    if remote.is_none() {
        println!("streams {rounds} rounds in {:?}", start.elapsed());
    }
}
