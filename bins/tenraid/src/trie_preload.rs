//! Preload the upper trie levels at startup.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tenrai_node::TraiDagChainStore;
use tracing::{info, warn};

pub(crate) struct TriePreload {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl TriePreload {
    pub(crate) fn start(store: TraiDagChainStore) -> Option<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let kept = store.shallow_trie_file();
        let (loaded, load_ended) = std::sync::mpsc::channel::<()>();
        let preload = {
            let (store, asked, kept) = (store.clone(), Arc::clone(&stop), kept.clone());
            std::thread::Builder::new()
                .name("trie-preload".to_owned())
                .spawn(move || {
                    tenrai_traidag::read_purpose::set_thread_read_purpose(
                        tenrai_traidag::read_purpose::ReadPurpose::Preload,
                    );
                    // Loading is one sequential read; the walk after it reads when the disk is idle.
                    tenrai_platform::step_back_this_thread();
                    if let Some(file) = &kept {
                        load_kept(&store, file, &asked);
                    }
                    drop(loaded);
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
                        Err(error) => {
                            warn!(%error, "upper trie levels could not be read into memory")
                        }
                    }
                })
        };
        let preload = match preload {
            Ok(thread) => thread,
            Err(error) => {
                warn!(%error, "no thread to read the upper trie levels into memory");
                return None;
            }
        };
        let mut threads = vec![preload];
        if let Some(file) = kept {
            let asked = Arc::clone(&stop);
            let keeper = std::thread::Builder::new()
                .name("trie-keep".to_owned())
                .spawn(move || {
                    tenrai_platform::step_back_this_thread();
                    tenrai_platform::yield_disk_this_thread();
                    // Nothing is written before what the last run kept is back.
                    let _ = load_ended.recv();
                    keep_for_restarts(&store, &file, &asked);
                });
            match keeper {
                Ok(thread) => threads.push(thread),
                Err(error) => {
                    warn!(%error, "no thread to keep the upper trie levels for the next start");
                }
            }
        }
        Some(Self { stop, threads })
    }
}

/// Save the first cache checkpoint while preloading can still be in progress.
const FIRST_KEEP: Duration = Duration::from_secs(30 * 60);
const KEEP_EVERY: Duration = Duration::from_secs(2 * 60 * 60);

fn load_kept(store: &TraiDagChainStore, file: &Path, stop: &AtomicBool) {
    let started = Instant::now();
    match store.load_shallow_trie(file, stop) {
        Ok(loaded) if loaded.nodes > 0 => info!(
            nodes = loaded.nodes,
            mib = loaded.bytes / (1024 * 1024),
            seconds = started.elapsed().as_secs(),
            complete = loaded.complete,
            "upper trie levels put back from the last run"
        ),
        Ok(_) => {}
        Err(error) => warn!(%error, "upper trie levels of the last run could not be read"),
    }
}

/// Writes the upper levels after [`FIRST_KEEP`] and then every [`KEEP_EVERY`] until the node stops.
fn keep_for_restarts(store: &TraiDagChainStore, file: &Path, stop: &AtomicBool) {
    let mut wait = FIRST_KEEP;
    while waited(wait, stop) {
        let started = Instant::now();
        match store.save_shallow_trie(file, stop) {
            Ok(saved) if saved.complete => info!(
                nodes = saved.nodes,
                mib = saved.bytes / (1024 * 1024),
                seconds = started.elapsed().as_secs(),
                "upper trie levels kept for the next start"
            ),
            Ok(_) => {}
            Err(error) => warn!(%error, "upper trie levels could not be kept for the next start"),
        }
        wait = KEEP_EVERY;
    }
}

/// Whether `wait` went by without the node stopping.
fn waited(wait: Duration, stop: &AtomicBool) -> bool {
    let started = Instant::now();
    while started.elapsed() < wait {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    !stop.load(Ordering::Acquire)
}

impl Drop for TriePreload {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
