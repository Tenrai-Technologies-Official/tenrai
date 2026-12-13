use super::routes::{MAX_ROUTED_MEMBERS, Members, RouteState};
use std::io;
use tenrai_primitives::Hash384;

use tenrai_primitives::member_bits::MEMBER_WORDS;

const ROUTE_UPDATE_VERSION: u8 = 1;
const WIDE_ROUTE_UPDATE_VERSION: u8 = 2;
const HEADER_BYTES: usize = 1 + 48 + 8 + 1;

pub(crate) const MAX_ROUTE_UPDATE_BYTES: usize =
    HEADER_BYTES + 1 + MAX_ROUTED_MEMBERS + 8 * MEMBER_WORDS + 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RouteUpdate {
    pub(crate) validator_set_id: Hash384,
    pub(crate) sequence: u64,
    pub(super) state: RouteState,
}

impl RouteUpdate {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let size = self.state.reach.len();
        let wide = size > 64;
        let mut bytes = Vec::with_capacity(MAX_ROUTE_UPDATE_BYTES);
        bytes.push(if wide {
            WIDE_ROUTE_UPDATE_VERSION
        } else {
            ROUTE_UPDATE_VERSION
        });
        bytes.extend_from_slice(self.validator_set_id.as_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        if wide {
            bytes.extend_from_slice(
                &u16::try_from(size)
                    .expect("bounded route table")
                    .to_be_bytes(),
            );
        } else {
            bytes.push(size as u8);
        }
        bytes.extend_from_slice(&self.state.reach);
        for word in &self.state.wants.words()[..if wide { MEMBER_WORDS } else { 1 }] {
            bytes.extend_from_slice(&word.to_be_bytes());
        }
        bytes.push(u8::from(self.state.aggregates));
        bytes
    }

    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < HEADER_BYTES + 1 {
            return Err(malformed());
        }
        let validator_set_id = Hash384(bytes[1..49].try_into().map_err(|_| malformed())?);
        let sequence = u64::from_be_bytes(bytes[49..57].try_into().map_err(|_| malformed())?);
        let (size, start, words) = match bytes[0] {
            ROUTE_UPDATE_VERSION if (1..=64).contains(&bytes[57]) => {
                (usize::from(bytes[57]), HEADER_BYTES, 1)
            }
            WIDE_ROUTE_UPDATE_VERSION => {
                let size = usize::from(u16::from_be_bytes([bytes[57], bytes[58]]));
                if !(65..=MAX_ROUTED_MEMBERS).contains(&size) {
                    return Err(malformed());
                }
                (size, HEADER_BYTES + 1, MEMBER_WORDS)
            }
            _ => return Err(malformed()),
        };
        let wants_at = start + size;
        let end = wants_at + 8 * words;
        if bytes.len() != end + 1 {
            return Err(malformed());
        }
        let reach = bytes[start..wants_at].to_vec();
        let mut bits = [0; MEMBER_WORDS];
        let (encoded, _) = bytes[wants_at..end].as_chunks::<8>();
        for (word, &chunk) in bits.iter_mut().zip(encoded) {
            *word = u64::from_be_bytes(chunk);
        }
        let wants = Members::from_words(bits);
        if !wants.without(Members::below(size)).is_empty() {
            return Err(malformed());
        }
        let aggregates = match bytes[end] {
            0 => false,
            1 => true,
            _ => return Err(malformed()),
        };
        Ok(Self {
            validator_set_id,
            sequence,
            state: RouteState {
                reach,
                wants,
                aggregates,
            },
        })
    }
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "validator route update is malformed",
    )
}

#[cfg(test)]
#[path = "tests/route_update.rs"]
mod tests;
