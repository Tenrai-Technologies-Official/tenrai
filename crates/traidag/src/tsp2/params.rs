//! What a rule set commits about private transfers.

use tenrai_primitives::{Hash384, sha384_domain_hash};

use super::profile::Tsp2Profile;

const CONSENSUS_PARAMS_DOMAIN: &[u8] = b"TRAI_TSP2_CONSENSUS_PARAMS_V1";

/// Whether a rule set runs private transfers, and under which profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2ConsensusParams(Option<Tsp2Profile>);

impl Tsp2ConsensusParams {
    pub const fn disabled() -> Self {
        Self(None)
    }

    /// Private transfers under `profile`.
    pub const fn private(profile: Tsp2Profile) -> Self {
        Self(Some(profile))
    }

    /// The private-transfer rules, if this rule set runs them.
    pub const fn private_profile(self) -> Option<Tsp2Profile> {
        self.0
    }

    /// The commitment the rule set's parameter hash takes.
    pub fn digest(self) -> Hash384 {
        match self.0 {
            None => sha384_domain_hash(CONSENSUS_PARAMS_DOMAIN, &[&[0]]),
            Some(profile) => sha384_domain_hash(
                CONSENSUS_PARAMS_DOMAIN,
                &[&[1], profile.digest().as_bytes()],
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_set_with_private_transfers_commits_their_profile() {
        let disabled = Tsp2ConsensusParams::disabled();
        let private = Tsp2ConsensusParams::private(Tsp2Profile::release());
        assert_eq!(disabled.private_profile(), None);
        assert_eq!(private.private_profile(), Some(Tsp2Profile::release()));
        assert_ne!(disabled.digest(), private.digest());
    }
}
