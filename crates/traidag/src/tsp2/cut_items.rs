//! Canonical private inputs for one cut. Every voter and follower executes
//! the same registrations and statements in the committed order.

use tenrai_primitives::Hash384;
use tenrai_wire::Decoder;
use thiserror::Error;

use super::profile::{TSP2_MAX_REGISTRATIONS_PER_CUT, TSP2_MAX_TRANSFERS_PER_CUT};

const MAX_REGISTRATIONS: usize = TSP2_MAX_REGISTRATIONS_PER_CUT as usize;
const MAX_STATEMENTS: usize = TSP2_MAX_TRANSFERS_PER_CUT as usize;
const STATEMENT_ID_BYTES: usize = 1 + 48;

/// The most bytes the items of one cut encode to.
pub const TSP2_CUT_ITEMS_MAX_BYTES: usize =
    1 + MAX_REGISTRATIONS * 48 + 1 + MAX_STATEMENTS * STATEMENT_ID_BYTES;

/// The classes of a private statement, in the order a cut executes them.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Tsp2StatementClass {
    Transfer = 0,
    Enter = 1,
    Exit = 2,
}

impl Tsp2StatementClass {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Transfer),
            1 => Some(Self::Enter),
            2 => Some(Self::Exit),
            _ => None,
        }
    }
}

/// One statement as a proposal names it; ordered as a cut executes them.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Tsp2StatementId {
    pub class: Tsp2StatementClass,
    pub digest: Hash384,
}

/// Any private item a node relays: one signed registration or one statement.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Tsp2ItemId {
    Statement(Tsp2StatementId),
    Registration(Hash384),
}

impl Tsp2ItemId {
    /// The bytes of one identifier on the wire.
    pub const BYTES: usize = STATEMENT_ID_BYTES;
    const REGISTRATION: u8 = 3;

    pub fn encode(&self) -> [u8; Self::BYTES] {
        let (kind, digest) = match self {
            Self::Statement(statement) => (statement.class as u8, statement.digest),
            Self::Registration(id) => (Self::REGISTRATION, *id),
        };
        let mut bytes = [0; Self::BYTES];
        bytes[0] = kind;
        bytes[1..].copy_from_slice(digest.as_bytes());
        bytes
    }

    /// None for an unknown kind or an empty identifier.
    pub fn from_bytes(bytes: &[u8; Self::BYTES]) -> Option<Self> {
        let digest = Hash384(bytes[1..].try_into().ok()?);
        if digest == Hash384::ZERO {
            return None;
        }
        if bytes[0] == Self::REGISTRATION {
            return Some(Self::Registration(digest));
        }
        let class = Tsp2StatementClass::from_byte(bytes[0])?;
        Some(Self::Statement(Tsp2StatementId { class, digest }))
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2CutItemsError {
    #[error("the cut names too many recipient registrations")]
    TooManyRegistrations,
    #[error("the cut names too many private statements")]
    TooManyStatements,
    #[error("the cut names an empty identifier")]
    ZeroId,
    #[error("the recipient registrations of the cut are not in execution order")]
    RegistrationOrder,
    #[error("the statements of the cut are not in execution order")]
    StatementOrder,
    #[error("the private items of the cut are not canonically encoded")]
    Encoding,
}

/// The registrations of a cut by ascending identifier, and its statements by class and digest.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tsp2CutItems {
    registrations: Vec<Hash384>,
    statements: Vec<Tsp2StatementId>,
}

impl Tsp2CutItems {
    pub fn new(
        registrations: Vec<Hash384>,
        statements: Vec<Tsp2StatementId>,
    ) -> Result<Self, Tsp2CutItemsError> {
        if registrations.len() > MAX_REGISTRATIONS {
            return Err(Tsp2CutItemsError::TooManyRegistrations);
        }
        if statements.len() > MAX_STATEMENTS {
            return Err(Tsp2CutItemsError::TooManyStatements);
        }
        if registrations.contains(&Hash384::ZERO)
            || statements
                .iter()
                .any(|statement| statement.digest == Hash384::ZERO)
        {
            return Err(Tsp2CutItemsError::ZeroId);
        }
        if registrations.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Tsp2CutItemsError::RegistrationOrder);
        }
        if statements.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Tsp2CutItemsError::StatementOrder);
        }
        Ok(Self {
            registrations,
            statements,
        })
    }

    pub fn registrations(&self) -> &[Hash384] {
        &self.registrations
    }

    pub fn statements(&self) -> &[Tsp2StatementId] {
        &self.statements
    }

    pub fn is_empty(&self) -> bool {
        self.registrations.is_empty() && self.statements.is_empty()
    }

    /// Every item of the cut as a node fetches it.
    pub fn ids(&self) -> impl Iterator<Item = Tsp2ItemId> + '_ {
        self.registrations
            .iter()
            .map(|id| Tsp2ItemId::Registration(*id))
            .chain(
                self.statements
                    .iter()
                    .map(|statement| Tsp2ItemId::Statement(*statement)),
            )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            2 + self.registrations.len() * 48 + self.statements.len() * STATEMENT_ID_BYTES,
        );
        bytes.push(self.registrations.len() as u8);
        for id in &self.registrations {
            bytes.extend_from_slice(id.as_bytes());
        }
        bytes.push(self.statements.len() as u8);
        for statement in &self.statements {
            bytes.push(statement.class as u8);
            bytes.extend_from_slice(statement.digest.as_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Tsp2CutItemsError> {
        let mut decoder = Decoder::new(bytes);
        let encoding = |_| Tsp2CutItemsError::Encoding;
        let count = usize::from(decoder.u8().map_err(encoding)?);
        if count > MAX_REGISTRATIONS {
            return Err(Tsp2CutItemsError::TooManyRegistrations);
        }
        let mut registrations = Vec::with_capacity(count);
        for _ in 0..count {
            registrations.push(decoder.hash384().map_err(encoding)?);
        }
        let count = usize::from(decoder.u8().map_err(encoding)?);
        if count > MAX_STATEMENTS {
            return Err(Tsp2CutItemsError::TooManyStatements);
        }
        let mut statements = Vec::with_capacity(count);
        for _ in 0..count {
            let class = Tsp2StatementClass::from_byte(decoder.u8().map_err(encoding)?)
                .ok_or(Tsp2CutItemsError::Encoding)?;
            statements.push(Tsp2StatementId {
                class,
                digest: decoder.hash384().map_err(encoding)?,
            });
        }
        decoder.ensure_finished().map_err(encoding)?;
        Self::new(registrations, statements)
    }
}

#[cfg(test)]
mod tests;
