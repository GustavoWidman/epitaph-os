use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

const CLIENTS: u8 = 32;
const ROUNDS: u8 = 16;

fn main() -> io::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_io()
        .build()?
        .block_on(echo())
}

async fn echo() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    tokio::fs::write("/tmp/endpoint", listener.local_addr()?.to_string()).await?;
    let address = tokio::fs::read_to_string("/tmp/endpoint").await?;
    let mut tasks = JoinSet::new();
    for id in 0..CLIENTS {
        let address = address.clone();
        tasks.spawn(async move {
            let mut stream = TcpStream::connect(address).await?;
            let mut reply = [0; 1024];
            for round in 0..ROUNDS {
                let mut message = [id; 1024];
                message[0] = round;
                stream.write_all(&message).await?;
                stream.read_exact(&mut reply).await?;
                assert_eq!(message, reply);
            }
            stream.shutdown().await
        });
    }
    for _ in 0..CLIENTS {
        let (mut stream, _) = listener.accept().await?;
        tasks.spawn(async move {
            let (mut reader, mut writer) = stream.split();
            let bytes = io::copy(&mut reader, &mut writer).await?;
            assert_eq!(bytes, u64::from(ROUNDS) * 1024);
            Ok(())
        });
    }
    while let Some(task) = tasks.join_next().await {
        task.unwrap()?;
    }
    Ok(())
}
