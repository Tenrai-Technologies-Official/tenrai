//! The heap of one verification, valid or not, against the scratch bytes a node charges for it.
//!
//! The allocator of this test binary counts every byte the verifier holds. One test function runs
//! the cases one after the other, so no other test allocates in between.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
};

use tenrai_tsp2_verifier::{
    MAX_PROOF_BYTES, STATEMENT_DIGEST_BYTES, Tsp2Circuit, Tsp2Verifier, VERIFIER_SCRATCH_BYTES,
};

/// Every circuit's proof and statement digest, as `tests/compatibility.rs` reads them.
const VECTORS: [(Tsp2Circuit, &[u8], &str); 5] = [
    (
        Tsp2Circuit::Transfer,
        include_bytes!("vectors/q1/transfer-proof.bin"),
        include_str!("vectors/q1/transfer-statement-digest.hex"),
    ),
    (
        Tsp2Circuit::Enter1,
        include_bytes!("vectors/q1/enter-1-proof.bin"),
        include_str!("vectors/q1/enter-1-statement-digest.hex"),
    ),
    (
        Tsp2Circuit::Enter2,
        include_bytes!("vectors/q1/enter-2-proof.bin"),
        include_str!("vectors/q1/enter-2-statement-digest.hex"),
    ),
    (
        Tsp2Circuit::Exit1,
        include_bytes!("vectors/q1/exit-1-proof.bin"),
        include_str!("vectors/q1/exit-1-statement-digest.hex"),
    ),
    (
        Tsp2Circuit::Exit2,
        include_bytes!("vectors/q1/exit-2-proof.bin"),
        include_str!("vectors/q1/exit-2-statement-digest.hex"),
    ),
];

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is passed on to the system allocator unchanged; only the sizes are counted.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let held = HELD.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(held, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most bytes `run` held at one time beyond what was held before it.
fn peak_of(run: impl FnOnce()) -> usize {
    let before = HELD.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    run();
    PEAK.load(Ordering::Relaxed) - before
}

fn digest(text: &str) -> [u8; STATEMENT_DIGEST_BYTES] {
    let text = text.trim();
    std::array::from_fn(|index| {
        u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex digest")
    })
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

#[test]
fn no_input_makes_a_verification_hold_more_than_the_charged_scratch_bytes() {
    let charged = usize::try_from(VERIFIER_SCRATCH_BYTES).expect("the charge fits a usize");
    let verifiers: Vec<Tsp2Verifier> = VECTORS
        .iter()
        .map(|(circuit, ..)| {
            Tsp2Verifier::pinned(*circuit).expect("the release carries the pinned key")
        })
        .collect();

    let mut valid = 0;
    for ((circuit, proof, digest_hex), verifier) in VECTORS.iter().zip(&verifiers) {
        let held = peak_of(|| {
            verifier
                .verify(proof, &digest(digest_hex))
                .expect("the laboratory proof verifies")
        });
        assert!(
            held <= charged,
            "a valid {circuit:?} proof held {held} bytes, {charged} are charged"
        );
        valid = valid.max(held);
    }

    // The longest input the decoder reads, whose first vector, the four commitment roots, claims
    // every byte that follows: the decoder fills that vector until the input ends.
    const ROOTS: usize = 54;
    let (_, proof, digest_hex) = VECTORS[0];
    assert_eq!(
        proof[ROOTS..ROOTS + 8],
        4_u64.to_le_bytes(),
        "the encoding of the roots moved"
    );
    let mut longest = proof.to_vec();
    longest[ROOTS..ROOTS + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut rng = Rng(0x5eed_00a3);
    longest.resize_with(MAX_PROOF_BYTES, || rng.next() as u8);
    let filled = peak_of(|| {
        assert!(
            verifiers[0].verify(&longest, &digest(digest_hex)).is_err(),
            "the longest input was accepted"
        )
    });
    assert!(
        filled <= charged,
        "the longest input held {filled} bytes, {charged} are charged"
    );

    let mut rng = Rng(0x5eed_00a2);
    let mut largest = (0, String::new());
    for case in 0..240 {
        let index = case % VECTORS.len();
        let (circuit, original, digest_hex) = VECTORS[index];
        let mut proof = original.to_vec();
        let kind = match (case / VECTORS.len()) % 4 {
            0 => {
                let start = 22 + 8 * rng.below((proof.len() - 30) / 8);
                let huge = (rng.next() >> 1) | (1 << 40);
                proof[start..start + 8].copy_from_slice(&huge.to_le_bytes());
                "length prefix"
            }
            1 => {
                let start = 22 + 8 * rng.below((proof.len() - 30) / 8);
                let count = 1_u64 << (20 + rng.below(12));
                proof[start..start + 8].copy_from_slice(&count.to_le_bytes());
                "large count"
            }
            2 => {
                proof.truncate(22 + rng.below(proof.len() - 22));
                "truncation"
            }
            _ => {
                let position = 22 + rng.below(proof.len() - 22);
                proof[position] ^= 1 << rng.below(8);
                "bit"
            }
        };
        let held = peak_of(|| {
            let result = verifiers[index].verify(&proof, &digest(digest_hex));
            assert!(
                result.is_err(),
                "{circuit:?} mutation {case} ({kind}) was accepted"
            );
        });
        assert!(
            held <= charged,
            "{circuit:?} mutation {case} ({kind}) held {held} bytes, {charged} are charged"
        );
        if held > largest.0 {
            largest = (held, format!("{circuit:?} mutation {case} ({kind})"));
        }
    }
    println!(
        "a valid proof held at most {valid} bytes, the longest input {filled}, the largest mutation {} ({}); \
         {charged} are charged",
        largest.0, largest.1
    );
}
