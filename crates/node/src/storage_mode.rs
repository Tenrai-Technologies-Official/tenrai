use serde::{Deserialize, Deserializer, Serialize};
use std::{fmt, str::FromStr};
use tenrai_primitives::params::node::{
    DEFAULT_FULL_BODY_HISTORY_DAYS, DEFAULT_FULL_HISTORY_DAYS, DEFAULT_PRUNE_DAYS, MAX_PRUNE_DAYS,
    MIN_PRUNE_DAYS,
};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageMode {
    #[default]
    Full,
    Archive,
    Pruned,
}

impl StorageMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Archive => "archive",
            Self::Pruned => "pruned",
        }
    }
}

impl fmt::Display for StorageMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for StorageMode {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "full" => Ok(Self::Full),
            "archive" => Ok(Self::Archive),
            "pruned" => Ok(Self::Pruned),
            _ => Err(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct StorageConfig {
    pub mode: StorageMode,
    /// Requested query-history days. Full nodes target one day of canonical bodies;
    /// pruned nodes use the whole horizon. Recovery and transfer guarantees may retain more.
    pub prune_days: u16,
}

impl<'de> Deserialize<'de> for StorageConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            mode: StorageMode,
            #[serde(default, deserialize_with = "configured_prune_days")]
            prune_days: Option<u16>,
        }

        let fields = Fields::deserialize(deserializer)?;
        let default = match fields.mode {
            StorageMode::Full => DEFAULT_FULL_HISTORY_DAYS,
            StorageMode::Pruned | StorageMode::Archive => DEFAULT_PRUNE_DAYS,
        };
        Ok(Self {
            mode: fields.mode,
            prune_days: fields.prune_days.unwrap_or(default),
        })
    }
}

fn configured_prune_days<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u16>, D::Error> {
    u16::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum StorageConfigError {
    #[error("pruning retention must be between {MIN_PRUNE_DAYS} and {MAX_PRUNE_DAYS} days")]
    PruneDays,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            mode: StorageMode::Full,
            prune_days: DEFAULT_FULL_HISTORY_DAYS,
        }
    }
}

impl StorageConfig {
    pub fn full(days: u16) -> Result<Self, StorageConfigError> {
        let config = Self {
            mode: StorageMode::Full,
            prune_days: days,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn pruned(days: u16) -> Result<Self, StorageConfigError> {
        let config = Self {
            mode: StorageMode::Pruned,
            prune_days: days,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(self) -> Result<(), StorageConfigError> {
        if self.mode != StorageMode::Archive
            && !(MIN_PRUNE_DAYS..=MAX_PRUNE_DAYS).contains(&self.prune_days)
        {
            return Err(StorageConfigError::PruneDays);
        }
        Ok(())
    }

    pub const fn prune_days(self) -> Option<u16> {
        match self.mode {
            StorageMode::Pruned | StorageMode::Full => Some(self.prune_days),
            StorageMode::Archive => None,
        }
    }

    /// Canonical transaction and witness history available for replay. Compact query facts may
    /// stay longer, but never stand in for canonical work on the wire.
    pub const fn body_history_days(self) -> Option<u16> {
        match self.mode {
            StorageMode::Full => Some(if self.prune_days < DEFAULT_FULL_BODY_HISTORY_DAYS {
                self.prune_days
            } else {
                DEFAULT_FULL_BODY_HISTORY_DAYS
            }),
            StorageMode::Pruned => Some(self.prune_days),
            StorageMode::Archive => None,
        }
    }

    /// Whether private notes, capsules and spends stay when their cuts go. A wallet restored from
    /// its seed finds its private money nowhere else, so a network without an archive needs them
    /// on every full and pruned node; consensus reads none of them.
    pub const fn keeps_private_rows(self) -> bool {
        true
    }
}

/// Authenticated, advisory storage metadata exchanged with peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StorageCapability {
    pub(crate) mode: StorageMode,
    pub(crate) prune_days: Option<u16>,
    pub(crate) archive_capable: bool,
}

impl Default for StorageCapability {
    /// What a node with the default settings advertises.
    fn default() -> Self {
        Self::from_config(StorageConfig::default(), false)
    }
}

impl StorageCapability {
    pub(crate) const fn from_config(config: StorageConfig, archive_capable: bool) -> Self {
        Self {
            mode: config.mode,
            prune_days: config.body_history_days(),
            archive_capable,
        }
    }

    /// Storage claims choose a source but never prove any history it returns.
    pub(crate) const fn is_consistent_for_history(self, height: u64, history_floor: u64) -> bool {
        if history_floor > height {
            return false;
        }
        match self.mode {
            StorageMode::Archive => {
                self.prune_days.is_none() && (!self.archive_capable || history_floor == 0)
            }
            StorageMode::Full | StorageMode::Pruned => match self.prune_days {
                Some(days) => {
                    days >= MIN_PRUNE_DAYS && days <= MAX_PRUNE_DAYS && !self.archive_capable
                }
                None => false,
            },
        }
    }

    /// Orders sync sources by local storage mode, with lower ranks tried first.
    /// Full and archive nodes prefer their own mode. Pruned nodes rank all equally.
    pub(crate) const fn source_rank_for(self, local: StorageMode) -> u8 {
        match (local, self.mode) {
            (StorageMode::Pruned, _)
            | (StorageMode::Archive, StorageMode::Archive)
            | (StorageMode::Full, StorageMode::Full) => 0,
            (StorageMode::Archive, StorageMode::Full)
            | (StorageMode::Full, StorageMode::Archive) => 1,
            (_, StorageMode::Pruned) => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct StorageStatus {
    pub mode: StorageMode,
    pub body_history_floor: u64,
    pub archive_capable: bool,
}

impl StorageStatus {
    /// Full and pruned nodes let their history go anyway. An archive exists to hold what it holds,
    /// from wherever it started, so it never gives that up by itself: its operator decides.
    pub const fn permits_automatic_history_recovery(self) -> bool {
        !matches!(self.mode, StorageMode::Archive) && !self.archive_capable
    }
}

#[cfg(test)]
mod tests;
