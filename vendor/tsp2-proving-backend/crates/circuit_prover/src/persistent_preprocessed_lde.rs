//! Admission checks for the public static LDE used by a persistent PCS tree.
//!
//! The persistent cache stores a trace column, whereas the PCS commits that
//! column after its FRI blowup.  Both the blown-up column domain and the
//! tree's lifting domain must be representable by the M31 circle domain before
//! a producer opens files or allocates an LDE buffer.

use std::error::Error;
use std::fmt;

use circuit_common::preprocessed::PersistentPreprocessedCacheMetadata;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::{MAX_CIRCLE_DOMAIN_LOG_SIZE, MIN_CIRCLE_DOMAIN_LOG_SIZE};

/// The validated public-domain dimensions for one static preprocessing
/// column.  This is deliberately independent of its values: the dimensions
/// are selected solely by the circuit cache metadata and PCS configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersistentPreprocessedLdeCapability {
    pub source_log_size: u32,
    pub lde_log_size: u32,
    pub lifting_log_size: u32,
}

/// Why a cache-backed static PCS LDE cannot be represented by the selected
/// M31 circle backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PersistentPreprocessedLdeCapabilityError {
    StaticCacheHasNoColumns,
    StaticColumnLengthNotPowerOfTwo {
        column_id: String,
        length: usize,
    },
    SourceDomainNotRepresentable {
        source_log_size: u32,
        maximum_log_size: u32,
    },
    LdeLogSizeOverflow {
        source_log_size: u32,
        log_blowup_factor: u32,
    },
    LdeDomainNotRepresentable {
        source_log_size: u32,
        log_blowup_factor: u32,
        lde_log_size: u32,
        maximum_log_size: u32,
    },
    LiftingBelowLde {
        lifting_log_size: u32,
        lde_log_size: u32,
    },
    LiftingDomainNotRepresentable {
        lifting_log_size: u32,
        maximum_log_size: u32,
    },
}

impl fmt::Display for PersistentPreprocessedLdeCapabilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaticCacheHasNoColumns => {
                write!(formatter, "persistent static preprocessing cache has no columns")
            }
            Self::StaticColumnLengthNotPowerOfTwo { column_id, length } => write!(
                formatter,
                "persistent static preprocessing column {column_id:?} has non-canonical length \
                 {length}; expected a nonzero power of two"
            ),
            Self::SourceDomainNotRepresentable { source_log_size, maximum_log_size } => write!(
                formatter,
                "preprocessed source domain 2^{source_log_size} is outside the M31 circle range \
                 2^{MIN_CIRCLE_DOMAIN_LOG_SIZE}..=2^{maximum_log_size}"
            ),
            Self::LdeLogSizeOverflow { source_log_size, log_blowup_factor } => write!(
                formatter,
                "preprocessed LDE log size overflows: {source_log_size} + {log_blowup_factor}"
            ),
            Self::LdeDomainNotRepresentable {
                source_log_size,
                log_blowup_factor,
                lde_log_size,
                maximum_log_size,
            } => write!(
                formatter,
                "preprocessed LDE domain 2^({source_log_size} + {log_blowup_factor}) = \
                 2^{lde_log_size} exceeds the M31 circle maximum 2^{maximum_log_size}"
            ),
            Self::LiftingBelowLde { lifting_log_size, lde_log_size } => write!(
                formatter,
                "preprocessed PCS lifting domain 2^{lifting_log_size} is smaller than the \
                 required LDE domain 2^{lde_log_size}"
            ),
            Self::LiftingDomainNotRepresentable { lifting_log_size, maximum_log_size } => write!(
                formatter,
                "preprocessed PCS lifting domain 2^{lifting_log_size} exceeds the M31 circle \
                 maximum 2^{maximum_log_size}"
            ),
        }
    }
}

impl Error for PersistentPreprocessedLdeCapabilityError {}

/// Returns the largest source-domain log size represented by the verified
/// public static cache columns.
///
/// This deliberately derives the value from canonical column lengths instead
/// of `PersistentPreprocessedCacheMetadata::trace_log_size`: a persistent PCS
/// tree commits the static columns it actually contains, while an assignment
/// tree has its own independently supplied dynamic trace dimension.
pub fn static_preprocessed_source_log_size(
    cache: &PersistentPreprocessedCacheMetadata,
) -> Result<u32, PersistentPreprocessedLdeCapabilityError> {
    let mut largest = None;
    for column in &cache.columns {
        if column.len == 0 || !column.len.is_power_of_two() {
            return Err(
                PersistentPreprocessedLdeCapabilityError::StaticColumnLengthNotPowerOfTwo {
                    column_id: column.id.id.clone(),
                    length: column.len,
                },
            );
        }
        largest = Some(largest.map_or(column.len.trailing_zeros(), |current: u32| {
            current.max(column.len.trailing_zeros())
        }));
    }
    largest.ok_or(PersistentPreprocessedLdeCapabilityError::StaticCacheHasNoColumns)
}

/// Validates the exact domain arithmetic used by the existing PCS path before
/// an LDE or a persistent Merkle tree is materialized.
///
/// `CommitmentTreeProver::new` evaluates each source column at
/// `source_log_size + log_blowup_factor`; the PCS then lifts that LDE to
/// `preprocessed_lifting_log_size` for the static Merkle tree.  Neither stage
/// may select a circle domain outside the backend's M31 range.  Callers pass
/// the actual source dimension for the tree they are validating.
pub fn validate_persistent_preprocessed_lde_capability(
    source_log_size: u32,
    pcs_config: PcsConfig,
) -> Result<PersistentPreprocessedLdeCapability, PersistentPreprocessedLdeCapabilityError> {
    validate_lde_capability(
        source_log_size,
        pcs_config.fri_config.log_blowup_factor,
        pcs_config.preprocessed_lifting_log_size,
    )
}

/// Validates the dynamic witness and interaction trace dimensions selected by
/// the existing PCS configuration before trace construction begins.
pub fn validate_dynamic_trace_lde_capability(
    source_log_size: u32,
    pcs_config: PcsConfig,
) -> Result<PersistentPreprocessedLdeCapability, PersistentPreprocessedLdeCapabilityError> {
    validate_lde_capability(
        source_log_size,
        pcs_config.fri_config.log_blowup_factor,
        pcs_config.trace_lifting_log_size,
    )
}

fn validate_lde_capability(
    source_log_size: u32,
    log_blowup_factor: u32,
    lifting_log_size: u32,
) -> Result<PersistentPreprocessedLdeCapability, PersistentPreprocessedLdeCapabilityError> {
    if !(MIN_CIRCLE_DOMAIN_LOG_SIZE..=MAX_CIRCLE_DOMAIN_LOG_SIZE).contains(&source_log_size) {
        return Err(PersistentPreprocessedLdeCapabilityError::SourceDomainNotRepresentable {
            source_log_size,
            maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
        });
    }

    let lde_log_size = source_log_size.checked_add(log_blowup_factor).ok_or(
        PersistentPreprocessedLdeCapabilityError::LdeLogSizeOverflow {
            source_log_size,
            log_blowup_factor,
        },
    )?;
    if lde_log_size > MAX_CIRCLE_DOMAIN_LOG_SIZE {
        return Err(PersistentPreprocessedLdeCapabilityError::LdeDomainNotRepresentable {
            source_log_size,
            log_blowup_factor,
            lde_log_size,
            maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
        });
    }

    if lifting_log_size < lde_log_size {
        return Err(PersistentPreprocessedLdeCapabilityError::LiftingBelowLde {
            lifting_log_size,
            lde_log_size,
        });
    }
    if lifting_log_size > MAX_CIRCLE_DOMAIN_LOG_SIZE {
        return Err(PersistentPreprocessedLdeCapabilityError::LiftingDomainNotRepresentable {
            lifting_log_size,
            maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
        });
    }

    Ok(PersistentPreprocessedLdeCapability { source_log_size, lde_log_size, lifting_log_size })
}

#[cfg(test)]
mod tests {
    use circuit_common::preprocessed::{
        PersistentPreprocessedCacheMetadata, PersistentPreprocessedColumnMetadata,
    };
    use stwo::core::fri::FriConfig;
    use stwo::core::pcs::PcsConfig;
    use stwo::core::poly::circle::MAX_CIRCLE_DOMAIN_LOG_SIZE;
    use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

    use super::{
        PersistentPreprocessedLdeCapability, PersistentPreprocessedLdeCapabilityError,
        static_preprocessed_source_log_size, validate_dynamic_trace_lde_capability,
        validate_persistent_preprocessed_lde_capability,
    };

    fn pcs_config(log_blowup_factor: u32, lifting_log_size: u32) -> PcsConfig {
        PcsConfig::from_fri_and_lifting_size(
            FriConfig::new(0, 0, log_blowup_factor, 1, 1),
            lifting_log_size,
        )
    }

    fn static_cache(
        trace_log_size: u32,
        column_lengths: &[usize],
    ) -> PersistentPreprocessedCacheMetadata {
        PersistentPreprocessedCacheMetadata {
            format_version: 3,
            binding_digest: [0; 48],
            content_digest: [0; 48],
            n_vars: 0,
            first_permutation_row: 0,
            n_outputs: 0,
            trace_log_size,
            columns: column_lengths
                .iter()
                .enumerate()
                .map(|(index, &len)| PersistentPreprocessedColumnMetadata {
                    id: PreProcessedColumnId { id: format!("static-{index}") },
                    len,
                    payload_bytes: 0,
                    digest: [0; 48],
                })
                .collect(),
        }
    }

    #[test]
    fn validates_representable_static_lde_before_any_storage_is_opened() {
        assert_eq!(
            validate_persistent_preprocessed_lde_capability(28, pcs_config(2, 30)),
            Ok(PersistentPreprocessedLdeCapability {
                source_log_size: 28,
                lde_log_size: 30,
                lifting_log_size: 30,
            })
        );
    }

    #[test]
    fn static_cache_uses_its_largest_column_not_the_dynamic_trace_log() {
        let cache = static_cache(5, &[8, 16]);
        let source_log_size = static_preprocessed_source_log_size(&cache).unwrap();
        assert_eq!(source_log_size, 4);
        assert_eq!(
            validate_persistent_preprocessed_lde_capability(source_log_size, pcs_config(2, 6)),
            Ok(PersistentPreprocessedLdeCapability {
                source_log_size: 4,
                lde_log_size: 6,
                lifting_log_size: 6,
            })
        );
    }

    #[test]
    fn dynamic_trace_dimension_is_checked_against_its_own_lifting_height() {
        let mut config = pcs_config(2, 30);
        config.trace_lifting_log_size = 32;
        assert_eq!(
            validate_dynamic_trace_lde_capability(30, config),
            Err(PersistentPreprocessedLdeCapabilityError::LdeDomainNotRepresentable {
                source_log_size: 30,
                log_blowup_factor: 2,
                lde_log_size: 32,
                maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
            })
        );
    }

    #[test]
    fn full_static_candidate_is_checked_at_its_actual_largest_column() {
        let cache = static_cache(30, &[8, 1_usize << 30]);
        let source_log_size = static_preprocessed_source_log_size(&cache).unwrap();
        assert_eq!(source_log_size, 30);
        assert_eq!(
            validate_persistent_preprocessed_lde_capability(source_log_size, pcs_config(2, 32)),
            Err(PersistentPreprocessedLdeCapabilityError::LdeDomainNotRepresentable {
                source_log_size: 30,
                log_blowup_factor: 2,
                lde_log_size: 32,
                maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
            })
        );
    }

    #[test]
    fn dynamic_tree_capability_is_checked_only_with_its_explicit_dimension() {
        assert_eq!(
            validate_persistent_preprocessed_lde_capability(30, pcs_config(2, 32)),
            Err(PersistentPreprocessedLdeCapabilityError::LdeDomainNotRepresentable {
                source_log_size: 30,
                log_blowup_factor: 2,
                lde_log_size: 32,
                maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
            })
        );
    }

    #[test]
    fn static_cache_rejects_noncanonical_column_lengths() {
        let cache = static_cache(5, &[8, 3]);
        assert_eq!(
            static_preprocessed_source_log_size(&cache),
            Err(PersistentPreprocessedLdeCapabilityError::StaticColumnLengthNotPowerOfTwo {
                column_id: "static-1".to_owned(),
                length: 3,
            })
        );
    }

    #[test]
    fn rejects_a_lifting_domain_below_the_existing_lde() {
        assert_eq!(
            validate_persistent_preprocessed_lde_capability(28, pcs_config(2, 29)),
            Err(PersistentPreprocessedLdeCapabilityError::LiftingBelowLde {
                lifting_log_size: 29,
                lde_log_size: 30,
            })
        );
    }

    #[test]
    fn rejects_a_lifting_domain_outside_the_circle_backend_range() {
        assert_eq!(
            validate_persistent_preprocessed_lde_capability(27, pcs_config(2, 31)),
            Err(PersistentPreprocessedLdeCapabilityError::LiftingDomainNotRepresentable {
                lifting_log_size: 31,
                maximum_log_size: MAX_CIRCLE_DOMAIN_LOG_SIZE,
            })
        );
    }
}
