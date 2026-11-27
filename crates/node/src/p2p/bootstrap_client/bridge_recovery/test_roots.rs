use std::sync::{Mutex, PoisonError};
use tenrai_primitives::Hash384;

static TRUSTED: Mutex<Vec<Hash384>> = Mutex::new(Vec::new());

pub(crate) fn trust(genesis_id: Hash384) {
    TRUSTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(genesis_id);
}

pub(super) fn trusted(genesis_id: Hash384) -> bool {
    TRUSTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&genesis_id)
}
