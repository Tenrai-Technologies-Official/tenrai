//! TSP-2 proof generation in a browser worker. Pass the wallet's prover
//! input locally and end the worker after the proof to release its memory.

#![feature(alloc_error_hook)]

use core::fmt::Write;
use std::alloc::{GlobalAlloc, Layout, System};
use tenrai_tsp2_circuits::prover::EXIT_INPUT_FORMAT;
use tracing::{Event, Id, Level, Metadata, Subscriber, span};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

/// `initThreadPool(threads)` of the threaded build: a page awaits it before the first proof.
#[cfg(target_feature = "atomics")]
pub use wasm_bindgen_rayon::init_thread_pool;

/// A prover input is about 65 KB; anything larger than this is not one.
const MAX_INPUT_BYTES: usize = 1 << 20;
const WASM_PAGE_BYTES: usize = 64 * 1024;
const MIB: usize = 1 << 20;
/// Browser prover memory budgets with headroom for more worker threads.
const LARGE_PROOF_MEMORY: usize = 2900 * MIB;
const EXIT_PROOF_MEMORY: usize = 760 * MIB;
const LARGEST_BLOCK: usize = 2000 * MIB;
/// The stages of a proof a page can show, as the prover names its spans in the order it enters them.
const STAGES: [&str; 8] = [
    "Preprocessed columns",
    "Base columns",
    "LogUp columns",
    "Composition",
    "Evaluate columns out of domain",
    "Compute FRI quotients",
    "Commit FRI layers",
    "Decommit trace trees",
];

#[wasm_bindgen]
extern "C" {
    /// The worker's console, the only way a failure is told once the module traps.
    #[wasm_bindgen(js_namespace = console)]
    fn error(message: &str);

    /// The worker's function that tells the page which stage a proof has reached.
    #[wasm_bindgen(js_namespace = globalThis, js_name = tenraiProverStage)]
    fn tell_stage(stage: &str);
}

/// A message in a fixed buffer, so a refused allocation can still be told.
struct Note {
    bytes: [u8; 160],
    length: usize,
}

impl Write for Note {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.length.saturating_add(text.len()).min(self.bytes.len());
        let taken = end - self.length;
        self.bytes[self.length..end].copy_from_slice(&text.as_bytes()[..taken]);
        self.length = end;
        Ok(())
    }
}

impl Note {
    fn tell(&self, fallback: &str) {
        error(core::str::from_utf8(&self.bytes[..self.length]).unwrap_or(fallback));
    }
}

/// Tells why the module traps before it does: a refused allocation with its size and the memory in
/// use, or a panic with its place. A panic's message could quote a value of the witness, so it stays
/// out; neither says anything of the input or its secrets.
#[wasm_bindgen(start)]
fn start() {
    std::alloc::set_alloc_error_hook(|layout| {
        let mut note = Note {
            bytes: [0; 160],
            length: 0,
        };
        let in_use = core::arch::wasm32::memory_size(0).saturating_mul(WASM_PAGE_BYTES);
        let _ = write!(
            note,
            "the prover could not allocate {} bytes with {} bytes of memory in use",
            layout.size(),
            in_use
        );
        note.tell("the prover could not allocate memory");
    });
    std::panic::set_hook(Box::new(|info| {
        let mut note = Note {
            bytes: [0; 160],
            length: 0,
        };
        let _ = match info.location() {
            Some(place) => write!(
                note,
                "the prover stopped at {}:{}",
                place.file(),
                place.line()
            ),
            None => write!(note, "the prover stopped"),
        };
        note.tell("the prover stopped");
    }));
}

/// Hears the prover's spans on the proving thread and tells the page the ones it can show.
struct StageWatch;

impl Subscriber for StageWatch {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_span() && *metadata.level() <= Level::INFO
    }

    fn new_span(&self, attributes: &span::Attributes<'_>) -> Id {
        let name = attributes.metadata().name();
        if STAGES.contains(&name) {
            tell_stage(name);
        }
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Reserve memory up front so an undersized browser fails before proving.
/// WASM memory cannot shrink. Allocate the largest block last to limit
/// incremental growth.
fn reserve_memory(bytes: usize) -> Result<(), String> {
    let last = bytes.min(LARGEST_BLOCK);
    let blocks = [bytes - last, last].map(|size| Layout::from_size_align(size, 16));
    let refused = || {
        format!(
            "this device or browser has no {} MiB of memory free for the proof",
            bytes / MIB
        )
    };
    let mut taken = Vec::with_capacity(blocks.len());
    let mut enough = true;
    for layout in blocks
        .into_iter()
        .flatten()
        .filter(|layout| layout.size() > 0)
    {
        // SAFETY: the layout has a size above zero.
        let block = unsafe { System.alloc(layout) };
        if block.is_null() {
            enough = false;
            break;
        }
        taken.push((block, layout));
    }
    for (block, layout) in taken.into_iter().rev() {
        // SAFETY: the block came from this allocator with this layout and was never used.
        unsafe { System.dealloc(block, layout) };
    }
    if enough { Ok(()) } else { Err(refused()) }
}

/// Proves whichever statement `input` describes (a transfer, an ENTER or an EXIT, by its format) and
/// refuses one whose notes do not open with its keys, whose values do not balance, or whose statement
/// differs from the one it builds, as the native prover does. The input is wiped before it returns.
#[wasm_bindgen]
pub fn prove(mut input: Vec<u8>) -> Result<Vec<u8>, JsError> {
    let result = if input.len() > MAX_INPUT_BYTES {
        Err("the prover input is larger than 1 MiB".to_owned())
    } else {
        let is_exit = input
            .windows(EXIT_INPUT_FORMAT.len())
            .any(|bytes| bytes == EXIT_INPUT_FORMAT.as_bytes());
        reserve_memory(if is_exit {
            EXIT_PROOF_MEMORY
        } else {
            LARGE_PROOF_MEMORY
        })
        .and_then(|()| {
            tracing::subscriber::with_default(StageWatch, || {
                tenrai_tsp2_circuits::prover::prove(&input)
            })
        })
    };
    input.zeroize();
    result.map_err(|error| JsError::new(&error))
}
