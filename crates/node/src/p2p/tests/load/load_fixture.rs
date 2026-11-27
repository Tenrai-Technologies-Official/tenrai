use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CommitteeSeat;
use crate::genesis::manifest::GenesisManifest;
use std::time::Instant;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Address, AddressNetwork, Hash384, SpendLock};
use tenrai_traidag::{GenesisAllocation, GenesisAllocationManifest, Network, OutPoint};

const DEVELOPMENT_MANIFEST: &[u8] =
    include_bytes!("../../../../../../config/development.traidag.json");

pub(crate) struct Spender {
    pub(crate) seed: MlDsa65KeygenSeed,
    pub(crate) address: String,
}

pub(crate) struct FundedGenesis {
    pub(crate) manifest: GenesisManifest,
    pub(crate) manifest_json: String,
    pub(crate) network: Network,
    pub(crate) spenders: Vec<Spender>,
    pub(crate) keygen_millis: u128,
    pub(crate) manifest_millis: u128,
    pub(crate) manifest_bytes: usize,
}

/// Funding is taken out of the genesis allocations, never added to the supply: out of the
/// largest, the treasury, and out of the next only what it does not hold. Each keeps an atom.
fn take_from_treasury(json: &str, atoms: u128) -> String {
    let mut amounts: Vec<u128> = json
        .split("\"amount\": ")
        .skip(1)
        .filter_map(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|digits| digits.parse().ok())
        })
        .collect();
    amounts.sort_unstable_by(|a, b| b.cmp(a));
    let (mut json, mut left) = (json.to_owned(), atoms);
    for held in amounts {
        if left == 0 {
            break;
        }
        let taken = left.min(held.saturating_sub(1));
        json = with_amount(&json, held, held - taken);
        left -= taken;
    }
    assert_eq!(left, 0, "the genesis allocations cover it");
    json
}

/// The manifest with one allocation of exactly `held` atoms holding `now`.
fn with_amount(json: &str, held: u128, now: u128) -> String {
    let pattern = format!("\"amount\": {held}");
    let mut from = 0;
    while let Some(found) = json[from..].find(&pattern) {
        let (start, end) = (from + found, from + found + pattern.len());
        if !json[end..].starts_with(|c: char| c.is_ascii_digit()) {
            return format!("{}\"amount\": {now}{}", &json[..start], &json[end..]);
        }
        from = end;
    }
    panic!("the manifest has an allocation of {held} atoms");
}

/// Development genesis funds available after reserving one atom per allocation.
pub(crate) fn genesis_funds() -> u128 {
    GenesisManifest::from_json(DEVELOPMENT_MANIFEST)
        .expect("the manifest parses")
        .allocations
        .iter()
        .map(|entry| entry.amount - 1)
        .sum()
}

fn add_allocations<'a>(json: &str, entries: impl Iterator<Item = (&'a str, u128)>) -> String {
    let key = json
        .find("\"allocations\"")
        .expect("the manifest has allocations");
    let at = key + json[key..].find('[').expect("the list opens") + 1;
    let mut added = String::new();
    for (address, amount) in entries {
        added.push_str("\n    {\n      \"address\": \"");
        added.push_str(address);
        added.push_str("\",\n      \"amount\": ");
        added.push_str(&amount.to_string());
        added.push_str("\n    },");
    }
    let mut out = String::with_capacity(json.len() + added.len());
    out.push_str(&json[..at]);
    out.push_str(&added);
    out.push_str(&json[at..]);
    out
}

pub(crate) fn spenders(count: usize, network: Network) -> (Vec<Spender>, u128) {
    let started = Instant::now();
    let spenders = (0..count)
        .map(|index| {
            let mut bytes = [0_u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
            bytes[8] = 0xA5;
            let seed = MlDsa65KeygenSeed::from_bytes(bytes);
            let address = Address::from_mldsa65_public_key(&seed.public_key().to_bytes())
                .to_text(network.address_network());
            Spender { seed, address }
        })
        .collect();
    (spenders, started.elapsed().as_millis())
}

/// The built profile for a network, without a funded fixture behind it.
pub(crate) fn profile_for(network: Network) -> tenrai_traidag::ConsensusProfile {
    (funded_for(network, 1, 1_000_000)
        .manifest
        .build()
        .expect("the genesis builds")
        .0)
        .genesis()
}

pub(crate) fn funded(count: usize, amount: u128) -> FundedGenesis {
    funded_for(Network::Development, count, amount)
}

/// Spenders come out of the treasury entry, so the supply does not move.
pub(crate) fn funded_for(network: Network, count: usize, amount: u128) -> FundedGenesis {
    let (spenders, keygen_millis) = spenders(count, network);
    let started = Instant::now();

    let mut text = String::from_utf8(DEVELOPMENT_MANIFEST.to_vec()).expect("the manifest is text");
    if network != Network::Development {
        text = text.replacen(
            "\"network\": \"development\"",
            &format!("\"network\": \"{}\"", network.as_str()),
            1,
        );
        for address in manifest_addresses() {
            let moved = Address::parse_for_network(&address, AddressNetwork::Development)
                .expect("a development address")
                .to_text(network.address_network());
            text = text.replace(&address, &moved);
        }
    }
    if network == Network::Testnet100 {
        // Keep the development target probability while calibrating it for 100 BPS.
        text = text
            .replacen("\"starting_bps\": 50", "\"starting_bps\": 100", 1)
            .replacen(
                "\"aggregate_hashes_per_second\": 800",
                "\"aggregate_hashes_per_second\": 1600",
                1,
            );
    }

    let taken = amount
        .checked_mul(count as u128)
        .expect("the funded total fits");
    let text = take_from_treasury(&text, taken);
    let json = add_allocations(
        &text,
        spenders
            .iter()
            .map(|spender| (spender.address.as_str(), amount)),
    );

    let manifest = GenesisManifest::from_json(json.as_bytes()).expect("the funded manifest parses");
    FundedGenesis {
        manifest,
        network,
        spenders,
        keygen_millis,
        manifest_millis: started.elapsed().as_millis(),
        manifest_bytes: json.len(),
        manifest_json: json,
    }
}

fn manifest_addresses() -> Vec<String> {
    let parsed = GenesisManifest::from_json(DEVELOPMENT_MANIFEST).expect("the manifest parses");
    let mut out: Vec<String> = parsed
        .allocations
        .iter()
        .map(|entry| entry.address.clone())
        .collect();
    for validator in &parsed.validators {
        out.push(validator.owner_address.clone());
        out.push(validator.reward_address.clone());
        out.push(validator.self_bond_address.clone());
    }
    out.sort_unstable();
    out.dedup();
    out
}

pub(crate) struct Validator {
    pub(crate) seed: MlDsa65KeygenSeed,
    pub(crate) validator_id: Hash384,
    pub(crate) address: String,
}

fn validators(count: usize, network: Network) -> Vec<Validator> {
    (0..count)
        .map(|index| {
            let mut bytes = [0_u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
            bytes[8] = 0xC0;
            let seed = MlDsa65KeygenSeed::from_bytes(bytes);
            let mut id = [0_u8; 48];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            id[8] = 0xC0;
            let address = Address::from_mldsa65_public_key(&seed.public_key().to_bytes())
                .to_text(network.address_network());
            Validator {
                seed,
                validator_id: Hash384(id),
                address,
            }
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Equal self-bonds: every seat weighs the same and the committee orders by validator ID.
pub(crate) fn committee_manifest(
    network: Network,
    spenders: usize,
    amount: u128,
    seats: usize,
    bond: u128,
) -> (FundedGenesis, Vec<Validator>) {
    staked_committee_manifest(network, spenders, amount, &vec![bond; seats])
}

/// One self-bond per member; the committee orders them by stake, then by validator ID.
pub(crate) fn staked_committee_manifest(
    network: Network,
    spenders: usize,
    amount: u128,
    bonds: &[u128],
) -> (FundedGenesis, Vec<Validator>) {
    let members = validators(bonds.len(), network);
    let mut fixture = funded_for(network, spenders, amount);

    let text = fixture.manifest_json.clone();
    let open = text
        .find("\"validators\"")
        .expect("the manifest has validators");
    let start = open + text[open..].find('[').expect("the list opens");
    let end = start + text[start..].find(']').expect("the list closes") + 1;

    let mut entries = String::from("[");
    for (index, member) in members.iter().enumerate() {
        if index > 0 {
            entries.push(',');
        }
        entries.push_str(&format!(
            "
    {{
      \"validator_id\": \"{}\",
      \"owner_address\": \"{}\",
      \"reward_address\": \"{}\",
      \"consensus_public_key\": \"{}\",
      \"overlay_endpoint_hex\": \"{}\",
      \"self_bond_address\": \"{}\",
      \"commission_bps\": 100
    }}",
            hex(member.validator_id.as_bytes()),
            member.address,
            member.address,
            hex(&member.seed.public_key().to_bytes()),
            hex(
                &crate::chain::engine::tests::validator_endpoint(index as u8 + 1).canonical_bytes()
            ),
            member.address,
        ));
    }
    entries.push_str(
        "
  ]",
    );

    let mut json = String::with_capacity(text.len() + entries.len());
    json.push_str(&text[..start]);
    json.push_str(&entries);
    json.push_str(&text[end..]);

    let json = take_from_treasury(&json, bonds.iter().sum());
    let json = add_allocations(
        &json,
        members
            .iter()
            .zip(bonds)
            .map(|(member, bond)| (member.address.as_str(), *bond)),
    );

    fixture.manifest =
        GenesisManifest::from_json(json.as_bytes()).expect("the committee manifest parses");
    fixture.manifest_bytes = json.len();
    fixture.manifest_json = json;
    (fixture, members)
}

/// Signer indices come from the built committee, not the input order.
pub(crate) fn seats_of(chain: &ChainStore, members: &[Validator]) -> Vec<CommitteeSeat> {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .expect("the finalized state");
    let committee = view.active_committee().expect("the genesis committee");
    let active = committee.active();
    members
        .iter()
        .filter_map(|member| {
            let index = active
                .iter()
                .position(|seat| seat.validator_id == member.validator_id)?;
            Some(CommitteeSeat {
                signer_index: index as u32,
                seed: MlDsa65KeygenSeed::from_bytes(*member.seed.as_bytes()),
            })
        })
        .collect()
}

/// The manifest sorts by lock, so a spender's index is not its insertion order.
pub(crate) fn genesis_outpoints(fixture: &FundedGenesis) -> Vec<(usize, OutPoint, u128)> {
    let (rules, _) = fixture.manifest.build().expect("the genesis builds");
    let family = fixture.network.address_network();
    let mut allocations = Vec::new();
    for entry in &fixture.manifest.allocations {
        let lock = Address::parse_for_network(&entry.address, family)
            .expect("an allocation address")
            .lock();
        allocations.push(GenesisAllocation::new(lock, entry.amount).expect("an allocation"));
    }
    let set = GenesisAllocationManifest::new(rules.genesis().emission(), allocations)
        .expect("the allocation manifest");

    fixture
        .spenders
        .iter()
        .enumerate()
        .filter_map(|(owner, spender)| {
            let lock = SpendLock::for_mldsa65(&spender.seed.public_key().to_bytes());
            let index = set
                .allocations()
                .iter()
                .position(|allocation| allocation.lock == lock)?;
            Some((owner, set.outpoint(index)?, set.allocations()[index].amount))
        })
        .collect()
}

#[cfg(test)]
#[path = "load_fixture_tests.rs"]
mod tests;
