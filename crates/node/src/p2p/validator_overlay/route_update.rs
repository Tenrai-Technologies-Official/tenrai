use super::routes::{MAX_ROUTED_MEMBERS, Members, RouteState};
use std::io;
use tenrai_primitives::Hash384;

const ROUTE_UPDATE_VERSION: u8 = 1;
const HEADER_BYTES: usize = 1 + 48 + 8 + 1;

pub(crate) const MAX_ROUTE_UPDATE_BYTES: usize = HEADER_BYTES + MAX_ROUTED_MEMBERS + 8 + 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RouteUpdate {
    pub(crate) validator_set_id: Hash384,
    pub(crate) sequence: u64,
    pub(super) state: RouteState,
}

impl RouteUpdate {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_BYTES + self.state.reach.len() + 9);
        bytes.push(ROUTE_UPDATE_VERSION);
        bytes.extend_from_slice(self.validator_set_id.as_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.push(
            u8::try_from(self.state.reach.len()).expect("route tables hold at most 64 members"),
        );
        bytes.extend_from_slice(&self.state.reach);
        bytes.extend_from_slice(&self.state.wants.bits().to_be_bytes());
        bytes.push(u8::from(self.state.aggregates));
        bytes
    }

    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < HEADER_BYTES || bytes[0] != ROUTE_UPDATE_VERSION {
            return Err(malformed());
        }
        let validator_set_id = Hash384(bytes[1..49].try_into().map_err(|_| malformed())?);
        let sequence = u64::from_be_bytes(bytes[49..57].try_into().map_err(|_| malformed())?);
        let size = usize::from(bytes[57]);
        if size > MAX_ROUTED_MEMBERS || bytes.len() != HEADER_BYTES + size + 9 {
            return Err(malformed());
        }
        let reach = bytes[HEADER_BYTES..HEADER_BYTES + size].to_vec();
        let wants_at = HEADER_BYTES + size;
        let wants = u64::from_be_bytes(
            bytes[wants_at..wants_at + 8]
                .try_into()
                .map_err(|_| malformed())?,
        );
        if size < MAX_ROUTED_MEMBERS && wants >> size != 0 {
            return Err(malformed());
        }
        let aggregates = match bytes[wants_at + 8] {
            0 => false,
            1 => true,
            _ => return Err(malformed()),
        };
        Ok(Self {
            validator_set_id,
            sequence,
            state: RouteState {
                reach,
                wants: Members::from_bits(wants),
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
