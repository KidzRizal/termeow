//! Transport in-process (mpsc). Untuk sidecar, binary `termeow-core`
//! menjembatani stdio framed ke pasangan channel yang sama.

use crate::{Command, Event};
use tokio::sync::mpsc;

/// Sisi host: kirim Command, terima Event.
pub struct HostSide {
    pub tx: mpsc::UnboundedSender<Command>,
    pub rx: mpsc::UnboundedReceiver<Event>,
}

/// Sisi core: terima Command, kirim Event.
pub struct CoreSide {
    pub rx: mpsc::UnboundedReceiver<Command>,
    pub tx: mpsc::UnboundedSender<Event>,
}

pub fn channel() -> (HostSide, CoreSide) {
    let (ctx, crx) = mpsc::unbounded_channel();
    let (etx, erx) = mpsc::unbounded_channel();
    (HostSide { tx: ctx, rx: erx }, CoreSide { rx: crx, tx: etx })
}
