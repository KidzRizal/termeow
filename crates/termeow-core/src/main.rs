//! Sidecar `termeow-core`: stdin/stdout framed MessagePack <-> core.
//! Log ke stderr (tanpa rahasia).

use termeow_proto::codec::{read_frame, write_frame};
use termeow_proto::{Command, Event};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().any(|a| a == "--version") {
        println!("termeow-core {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_env("TERMEOW_LOG"))
        .init();

    let (host, core) = termeow_proto::channel();
    let core_task = tokio::spawn(termeow_core::run(core));
    let termeow_proto::HostSide { tx, mut rx } = host;

    let reader = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        loop {
            match read_frame::<_, Command>(&mut stdin).await {
                Ok(Some(c)) => {
                    if tx.send(c).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::error!("frame tidak valid dari host: {e}");
                    break;
                }
            }
        }
        let _ = tx.send(Command::Shutdown);
    });

    let mut stdout = tokio::io::stdout();
    while let Some(ev) = rx.recv().await {
        let ev: Event = ev;
        if write_frame(&mut stdout, &ev).await.is_err() {
            break;
        }
    }
    let _ = core_task.await;
    reader.abort();
    Ok(())
}
