use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use termeow_proto::{Event, LogLevel, Prompt, PromptAnswer, PromptId, SessionId};
use tokio::sync::{mpsc, oneshot};

/// Konteks bersama: kanal event + registry prompt yang menunggu jawaban host.
pub(crate) struct Ctx {
    tx: mpsc::UnboundedSender<Event>,
    next_prompt: AtomicU64,
    pending: Mutex<HashMap<PromptId, (SessionId, oneshot::Sender<PromptAnswer>)>>,
    cancelled: Mutex<std::collections::HashSet<u64>>,
}

impl Ctx {
    pub fn new(tx: mpsc::UnboundedSender<Event>) -> Self {
        Self { tx, next_prompt: AtomicU64::new(1), pending: Mutex::new(HashMap::new()), cancelled: Mutex::default() }
    }

    pub fn emit(&self, e: Event) {
        let _ = self.tx.send(e);
    }

    pub fn log(&self, session_id: Option<SessionId>, level: LogLevel, message: impl Into<String>) {
        self.emit(Event::Log { session_id, level, message: message.into() });
    }

    /// Kirim prompt ke host dan tunggu jawabannya. Sesi ditutup = Cancel.
    pub async fn ask(&self, session_id: SessionId, prompt: Prompt) -> PromptAnswer {
        let id = self.next_prompt.fetch_add(1, Ordering::Relaxed);
        let (otx, orx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, (session_id, otx));
        self.emit(Event::Prompt { session_id, prompt_id: id, prompt });
        orx.await.unwrap_or(PromptAnswer::Cancel)
    }

    pub fn answer(&self, prompt_id: PromptId, answer: PromptAnswer) {
        if let Some((_, s)) = self.pending.lock().unwrap().remove(&prompt_id) {
            let _ = s.send(answer);
        }
    }

    /// Tandai transfer dibatalkan (dicek berkala oleh loop transfer).
    pub fn cancel_transfer(&self, id: u64) {
        self.cancelled.lock().unwrap().insert(id);
    }

    pub fn is_cancelled(&self, id: u64) -> bool {
        self.cancelled.lock().unwrap().contains(&id)
    }

    pub fn clear_transfer(&self, id: u64) {
        self.cancelled.lock().unwrap().remove(&id);
    }

    pub fn cancel_prompts_for(&self, session_id: SessionId) {
        let mut p = self.pending.lock().unwrap();
        let ids: Vec<_> = p.iter().filter(|(_, (s, _))| *s == session_id).map(|(k, _)| *k).collect();
        for id in ids {
            if let Some((_, s)) = p.remove(&id) {
                let _ = s.send(PromptAnswer::Cancel);
            }
        }
    }
}
