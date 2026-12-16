//! Four CPUs. Pass the path to the Linux build as the sole argument to
//! each server build, so the load generator is identical in all runs.
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Response, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

fn runtime(cpus: usize) -> Runtime {
    // SAFETY: one word covers all four guest CPUs.
    assert_eq!(
        unsafe { libc::sched_setaffinity(0, size_of::<usize>(), (&cpus as *const usize).cast()) },
        0
    );
    let mut builder = if cpus.count_ones() == 1 {
        Builder::new_current_thread()
    } else {
        let mut b = Builder::new_multi_thread();
        b.worker_threads(cpus.count_ones() as usize);
        b
    };
    builder.enable_all().build().unwrap()
}

fn cpu() -> f64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is writable.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) },
        0
    );
    t.tv_sec as f64 + t.tv_nsec as f64 * 1e-9
}

async fn serve(listener: TcpListener, http: bool, size: usize) {
    let body = Bytes::from(vec![42; size]);
    loop {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let body = body.clone();
        tokio::spawn(async move {
            if http {
                let service = service_fn(move |_| {
                    let reply = Response::new(Full::new(body.clone()));
                    async { Ok::<_, Infallible>(reply) }
                });
                http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), service)
                    .await
                    .unwrap();
            } else {
                let mut buf = vec![0; size];
                while socket.read_exact(&mut buf).await.is_ok() {
                    socket.write_all(&buf).await.unwrap();
                }
            }
        });
    }
}

async fn load(addr: SocketAddr, clients: usize, http: bool, size: usize) {
    let start = Arc::new(Barrier::new(clients + 1));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut tasks = JoinSet::new();
    for _ in 0..clients {
        let start = start.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.set_nodelay(true).unwrap();
            let request = if http {
                b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec()
            } else {
                vec![42; size]
            };
            stream.write_all(&request).await.unwrap();
            // Hyper's headers (including the date) have fixed lengths here.
            let mut reply = vec![0; size];
            if http {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(stream.read_u8().await.unwrap());
                    assert!(header.len() < 512);
                }
                assert!(header.starts_with(b"HTTP/1.1 200"));
                reply.resize(size + header.len(), 0);
            }
            stream.read_exact(&mut reply[..size]).await.unwrap();
            assert!(reply[..size].iter().all(|&v| v == 42));
            start.wait().await;
            start.wait().await;
            let mut count = 0u64;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                stream.write_all(&request).await.unwrap();
                stream.read_exact(&mut reply).await.unwrap();
                count += 1;
            }
            count
        });
    }
    start.wait().await;
    println!("ready");
    std::io::stdin().read_exact(&mut [0]).unwrap();
    let t = Instant::now();
    start.wait().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut count = 0;
    while let Some(result) = tasks.join_next().await {
        count += result.unwrap();
    }
    println!("{}", count as f64 / t.elapsed().as_secs_f64());
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.len() > 2 {
        runtime(args[1].parse().unwrap()).block_on(load(
            args[2].parse().unwrap(),
            args[3].parse().unwrap(),
            args[4].parse().unwrap(),
            args[5].parse().unwrap(),
        ));
        return;
    }
    for (cpus, http, size, clients) in [
        (1, false, 64, 1),
        (1, false, 64, 64),
        (1, false, 64, 1000),
        (1, false, 65536, 64),
        (1, true, 1024, 64),
        (1, true, 65536, 64),
        (7, true, 1024, 64),
        (7, true, 65536, 64),
    ] {
        runtime(cpus).block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(serve(listener, http, size));
            let (rate, busy) = tokio::task::spawn_blocking(move || {
                let mut child = Command::new(std::env::args().nth(1).unwrap())
                    .args([
                        (15 ^ cpus).to_string(),
                        addr.to_string(),
                        clients.to_string(),
                        http.to_string(),
                        size.to_string(),
                    ])
                    .stdout(Stdio::piped())
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
                assert_eq!(lines.next().unwrap().unwrap(), "ready");
                let t = Instant::now();
                let c = cpu();
                child.stdin.take().unwrap().write_all(b"g").unwrap();
                let rate: f64 = lines.next().unwrap().unwrap().parse().unwrap();
                let busy =
                    (cpu() - c) * 100.0 / t.elapsed().as_secs_f64() / cpus.count_ones() as f64;
                assert!(child.wait().unwrap().success());
                (rate, busy)
            })
            .await
            .unwrap();
            let protocol = if http { "http" } else { "echo" };
            let name = format!("{protocol}_{}_{size}_{clients}", cpus.count_ones());
            println!("bench {name} {rate:.0} req/s");
            println!("bench {name}_cpu {busy:.2} %");
        });
    }
}
