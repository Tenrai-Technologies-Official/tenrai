//! Preload the upper trie levels at startup.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;
use tenrai_node::TraiDagChainStore;
use tracing::{info, warn};

pub(crate) struct TriePreload {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl TriePreload {
    pub(crate) fn start(store: TraiDagChainStore) -> Option<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let asked = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("trie-preload".to_owned())
            .spawn(move || {
                tenrai_traidag::read_purpose::set_thread_read_purpose(
                    tenrai_traidag::read_purpose::ReadPurpose::Preload,
                );
                tenrai_platform::step_back_this_thread();
                tenrai_platform::yield_disk_this_thread();
                let started = Instant::now();
                match store.preload_shallow_trie(&asked) {
                    Ok(read) => info!(
                        nodes = read.nodes,
                        mib = read.bytes / (1024 * 1024),
                        seconds = started.elapsed().as_secs(),
                        replaced = read.replaced,
                        complete = read.complete,
                        "upper trie levels read into memory"
                    ),
                    Err(error) => warn!(%error, "upper trie levels could not be read into memory"),
                }
            });
        match thread {
            Ok(thread) => Some(Self {
                stop,
                thread: Some(thread),
            }),
            Err(error) => {
                warn!(%error, "no thread to read the upper trie levels into memory");
                None
            }
        }
    }
}

impl Drop for TriePreload {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
