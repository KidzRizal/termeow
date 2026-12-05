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
    // crash report lokal (disamarkan); host menentukan folder. Pengiriman hanya oleh host bila opt-in.
    if let Some(dir) = std::env::var_os(termeow_core::crash::CRASH_DIR_ENV) {
        termeow_core::crash::install_panic_hook("core", dir.into(), true);
    }
    if cfg!(debug_assertions) && std::env::var_os("TERMEOW_TEST_PANIC_CORE").is_some() {
        // khusus uji: panic di task terpisah (proses tetap hidup, seperti panic per sesi)
        tokio::spawn(async { panic!("uji crash core password=rahasia-uji ke root@db.internal.example") });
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
