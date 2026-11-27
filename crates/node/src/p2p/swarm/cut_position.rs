use tenrai_primitives::Hash384;

/// A received cut relative to one local finalized head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Position {
    Stale,
    Next,
    Ahead,
}

pub(super) fn announcement_position(
    head_height: u64,
    head_id: Hash384,
    height: u64,
    previous: Hash384,
) -> Position {
    if height <= head_height {
        return Position::Stale;
    }
    if height == head_height.saturating_add(1) && previous == head_id {
        return Position::Next;
    }
    Position::Ahead
}
