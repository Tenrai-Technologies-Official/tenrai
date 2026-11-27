use super::*;

pub(super) fn atoms(limbs: [u16; LIMBS]) -> u128 {
    limbs
        .iter()
        .rev()
        .fold(0, |value, limb| (value << 16) | u128::from(*limb))
}

pub(super) fn limbs(value: u128) -> [u16; LIMBS] {
    std::array::from_fn(|limb| (value >> (16 * limb)) as u16)
}

pub(super) fn padded<const N: usize>(values: [[u16; LIMBS]; N]) -> [[u16; LIMBS]; 2] {
    std::array::from_fn(|index| values.get(index).copied().unwrap_or([0; LIMBS]))
}

/// A lock with the ML-DSA-65 profile and a commitment no key opens to.
pub(super) const DESTINATION: [u8; DESTINATION_LOCK_BYTES] = {
    let mut lock = [0x5a; DESTINATION_LOCK_BYTES];
    lock[0] = 1;
    lock
};

/// The transfer's outputs as an ENTER: the same values, records and seeds, note IDs from the ENTER
/// intent, capsules sealed anew.
fn enter_fixture<const OUTPUTS: usize>() -> EnterWitness<OUTPUTS> {
    let transfer = transfer_fixture_for_test();
    let relation = transfer.relation;
    let outputs: [_; OUTPUTS] = std::array::from_fn(|index| relation.outputs[index]);
    let entered = outputs
        .iter()
        .map(|output| atoms(output.value_atoms))
        .sum::<u128>()
        + atoms(relation.fee);
    let statement = EnterStatement {
        context: relation.statement,
        fee: relation.fee,
        entered: limbs(entered),
        inputs_digest: [0x3c; SHA384_DIGEST_BYTES],
        outputs: [[[0; SHA384_DIGEST_BYTES]; 2]; OUTPUTS],
    };
    let mut witness = EnterWitness {
        statement,
        resource_schedule: relation.resource_schedule,
        anchor: relation.anchor,
        note_tree_root: note_membership_root_reference(relation.sources[0].membership),
        outputs,
        recipients: std::array::from_fn(|index| relation.anchor.output_recipients[index]),
        recipient_input_link_blindings: std::array::from_fn(|index| {
            transfer.output_recipient_input_link_blindings[index]
        }),
        recipient_continuation_blindings: std::array::from_fn(|index| {
            transfer.output_recipient_continuation_blindings[index]
        }),
        encapsulation_seeds: std::array::from_fn(|index| {
            transfer.output_encapsulation_seeds[index]
        }),
        capsule_contexts: [[0; SHA384_DIGEST_BYTES]; OUTPUTS],
        carry_codes: [0; LIMBS],
    };
    seal(&mut witness);
    witness.carry_codes = balance_carry_codes(
        [limbs(entered), [0; LIMBS]],
        padded(witness.outputs.map(|output| output.value_atoms)),
        relation.fee,
    )
    .expect("the fixture balances");
    witness
}

/// Derives the note IDs from the statement's intent, seals the capsules and states the outputs.
pub(super) fn seal<const OUTPUTS: usize>(witness: &mut EnterWitness<OUTPUTS>) {
    let (chain_id, suite) = (
        witness.statement.context.chain_id,
        witness.statement.context.suite_binding_digest,
    );
    let intent = witness.statement.intent();
    for index in 0..OUTPUTS {
        let output = &mut witness.outputs[index];
        output.note_id = output_note_id_reference(intent, index as u8);
        let nonce: [u8; TSP2_CAPSULE_NONCE_BYTES] = [0x6d + index as u8; TSP2_CAPSULE_NONCE_BYTES];
        witness.capsule_contexts[index] = seal_output(
            chain_id,
            suite,
            output,
            &witness.recipients[index],
            witness.encapsulation_seeds[index],
            nonce,
        )
        .expect("the fixture seals");
        let commitment = output_note_commitment_reference(chain_id, suite, *output);
        witness.statement.outputs[index] = [
            commitment,
            output_capsule_digest_reference(chain_id, suite, commitment, *output),
        ];
    }
}

/// The transfer's sources as an EXIT to one destination.
fn exit_fixture<const SOURCES: usize>() -> ExitWitness<SOURCES> {
    let transfer = transfer_fixture_for_test();
    let relation = transfer.relation;
    let sources: [SourceSpendWitness; SOURCES] =
        std::array::from_fn(|index| source_witness(transfer, index));
    let amount = sources
        .iter()
        .map(|source| atoms(source.value_atoms))
        .sum::<u128>()
        - atoms(relation.fee);
    let carry_codes = balance_carry_codes(
        padded(sources.map(|source| source.value_atoms)),
        [limbs(amount), [0; LIMBS]],
        relation.fee,
    )
    .expect("the fixture balances");
    ExitWitness {
        statement: ExitStatement {
            context: relation.statement,
            fee: relation.fee,
            amount: limbs(amount),
            destination: DESTINATION,
            nullifiers: sources.map(source_nullifier_reference),
        },
        sources,
        anchor: relation.anchor,
        carry_codes,
    }
}

type EnterChange<const N: usize> = (&'static str, fn(&mut EnterWitness<N>));

type ExitChange<const N: usize> = (&'static str, fn(&mut ExitWitness<N>));

/// Each changes one private input or gives the honest notes a statement that is not theirs; the
/// statement's digest is always the digest of the statement in the witness, so that only the
/// circuit can notice.
fn enter_changes<const N: usize>() -> Vec<EnterChange<N>> {
    vec![
        ("balance: output value", |w| {
            w.outputs[0].value_atoms[0] ^= 1
        }),
        ("balance: carry code", |w| w.carry_codes[0] ^= 1),
        ("commitment: output blinding", |w| {
            w.outputs[0].note_blinding[3] ^= 1
        }),
        ("note id: other value", |w| w.outputs[N - 1].note_id[0] ^= 1),
        ("note floor: remainder", |w| {
            w.outputs[0].floor_remainder[0] ^= 1
        }),
        ("capsule: tag", |w| {
            w.outputs[0].capsule_bytes[TSP2_CAPSULE_BYTES - 1] ^= 1
        }),
        ("capsule: nonce", |w| {
            w.outputs[N - 1].capsule_bytes[TSP2_CAPSULE_NONCE_OFFSET] ^= 1
        }),
        ("ML-KEM: encapsulation seed", |w| {
            w.encapsulation_seeds[0][0] ^= 1
        }),
        ("recipient: record key", |w| {
            w.recipients[0].ml_kem768_public_key[100] ^= 1
        }),
        ("recipient: path sibling", |w| {
            w.recipients[N - 1].siblings[0][0] ^= 1
        }),
        ("anchor: note tree root", |w| w.note_tree_root[0] ^= 1),
        ("anchor: frontier", |w| {
            w.anchor.note_tree_frontier[0][0] ^= 1
        }),
        ("schedule: preimage", |w| {
            w.resource_schedule.canonical_bytes[40] ^= 1
        }),
        ("statement: entered amount", |w| w.statement.entered[0] ^= 1),
        ("statement: inputs digest", |w| {
            w.statement.inputs_digest[0] ^= 1
        }),
        ("statement: fee", |w| w.statement.fee[0] ^= 1),
        ("statement: note commitment", |w| {
            w.statement.outputs[0][0][5] ^= 1
        }),
        ("statement: capsule digest", |w| {
            w.statement.outputs[N - 1][1][7] ^= 1
        }),
        ("statement: anchor root", |w| {
            w.statement.context.historic_anchor.private_state_root[3] ^= 1
        }),
        ("statement: chain id", |w| {
            w.statement.context.chain_id[0] ^= 1
        }),
        ("statement: zero intent nonce", |w| {
            w.statement.context.intent_nonce = [0; 32]
        }),
    ]
}

fn exit_changes<const N: usize>() -> Vec<ExitChange<N>> {
    let mut changes: Vec<ExitChange<N>> = vec![
        ("balance: source value", |w| {
            w.sources[0].value_atoms[0] ^= 1
        }),
        ("balance: carry code", |w| w.carry_codes[0] ^= 1),
        ("commitment: note blinding", |w| {
            w.sources[0].note_blinding[0] ^= 1
        }),
        ("ownership: authorization secret", |w| {
            w.sources[N - 1].owner_authorization_secret[0] ^= 1
        }),
        ("ownership: spend lock", |w| {
            w.sources[0].owner_spend_lock[2] ^= 1
        }),
        ("ML-KEM: owner key", |w| {
            w.sources[0].ml_kem768_public_key[100] ^= 1
        }),
        ("membership: note path sibling", |w| {
            w.sources[N - 1].membership.siblings[7][0] ^= 1
        }),
        ("membership: record path sibling", |w| {
            w.sources[0].recipient_membership.siblings[3][0] ^= 1
        }),
        ("anchor: frontier", |w| {
            w.anchor.recipient_record_log_frontier[0][0] ^= 1
        }),
        ("statement: nullifier", |w| {
            w.statement.nullifiers[N - 1][47] ^= 1
        }),
        ("statement: amount", |w| w.statement.amount[0] ^= 1),
        ("statement: zero amount", |w| {
            w.statement.fee = limbs(atoms(w.statement.fee) + atoms(w.statement.amount));
            w.statement.amount = [0; LIMBS];
        }),
        ("statement: fee", |w| w.statement.fee[0] ^= 1),
        ("statement: anchor root", |w| {
            w.statement.context.historic_anchor.private_state_root[3] ^= 1
        }),
        ("statement: chain id", |w| {
            w.statement.context.chain_id[0] ^= 1
        }),
    ];
    if N == 2 {
        changes.push(("statement: nullifiers in descending order", |w| {
            w.statement.nullifiers.swap(0, 1)
        }));
        changes.push(("sources: the same note twice", |w| {
            w.sources[1] = w.sources[0];
            w.statement.nullifiers[1] = w.statement.nullifiers[0];
        }));
    }
    changes
}

/// One of the four circuits.
#[derive(Clone, Copy, Debug)]
pub(super) enum Circuit {
    Enter1,
    Enter2,
    Exit1,
    Exit2,
}

pub(super) const CIRCUITS: [Circuit; 4] = [
    Circuit::Enter1,
    Circuit::Enter2,
    Circuit::Exit1,
    Circuit::Exit2,
];

/// A witnessed assignment and the outputs a verifier expects for its statement.
pub(super) struct Instance {
    pub(super) name: String,
    pub(super) assignment: FinalizedContext<QM31>,
    pub(super) public: Vec<QM31>,
    pub(super) statement: Vec<u8>,
    pub(super) digest: [u8; SHA384_DIGEST_BYTES],
}

pub(super) fn instance(
    name: impl Into<String>,
    assignment: FinalizedContext<QM31>,
    digest: [u8; SHA384_DIGEST_BYTES],
    statement: Vec<u8>,
) -> Instance {
    let public = Tsp2StatementDigestBinding::from_sha384_digest(digest)
        .words()
        .to_vec();
    Instance {
        name: name.into(),
        assignment,
        public,
        statement,
        digest,
    }
}

fn enter_instance<const N: usize>(name: &str, witness: EnterWitness<N>) -> Instance {
    instance(
        name,
        enter_assignment(&witness),
        witness.statement.digest(),
        witness.statement.bytes(),
    )
}

fn exit_instance<const N: usize>(name: &str, witness: ExitWitness<N>) -> Instance {
    instance(
        name,
        exit_assignment(&witness),
        witness.statement.digest(),
        witness.statement.bytes(),
    )
}

impl Circuit {
    pub(super) fn file(self) -> &'static str {
        match self {
            Self::Enter1 => "enter-1",
            Self::Enter2 => "enter-2",
            Self::Exit1 => "exit-1",
            Self::Exit2 => "exit-2",
        }
    }

    pub(super) fn topology(self) -> GateProgram {
        match self {
            Self::Enter1 => enter_topology::<1>(),
            Self::Enter2 => enter_topology::<2>(),
            Self::Exit1 => exit_topology::<1>(),
            Self::Exit2 => exit_topology::<2>(),
        }
    }

    pub(super) fn honest(self) -> Instance {
        match self {
            Self::Enter1 => enter_instance("honest", enter_fixture::<1>()),
            Self::Enter2 => enter_instance("honest", enter_fixture::<2>()),
            Self::Exit1 => exit_instance("honest", exit_fixture::<1>()),
            Self::Exit2 => exit_instance("honest", exit_fixture::<2>()),
        }
    }

    /// A second valid instance with another statement.
    pub(super) fn other(self) -> Instance {
        match self {
            Self::Enter1 => enter_instance("other", other_enter::<1>()),
            Self::Enter2 => enter_instance("other", other_enter::<2>()),
            Self::Exit1 => exit_instance("other", other_exit::<1>()),
            Self::Exit2 => exit_instance("other", other_exit::<2>()),
        }
    }

    pub(super) fn invalid(self) -> Vec<Instance> {
        fn enter<const N: usize>() -> Vec<Instance> {
            enter_changes::<N>()
                .into_iter()
                .map(|(name, change)| {
                    let mut witness = enter_fixture::<N>();
                    change(&mut witness);
                    enter_instance(name, witness)
                })
                .collect()
        }
        fn exit<const N: usize>() -> Vec<Instance> {
            exit_changes::<N>()
                .into_iter()
                .map(|(name, change)| {
                    let mut witness = exit_fixture::<N>();
                    change(&mut witness);
                    exit_instance(name, witness)
                })
                .collect()
        }
        match self {
            Self::Enter1 => enter::<1>(),
            Self::Enter2 => enter::<2>(),
            Self::Exit1 => exit::<1>(),
            Self::Exit2 => exit::<2>(),
        }
    }
}

/// Another intent and other capsules for the same notes.
fn other_enter<const N: usize>() -> EnterWitness<N> {
    let mut witness = enter_fixture::<N>();
    witness.statement.inputs_digest = [0x4d; SHA384_DIGEST_BYTES];
    witness
        .encapsulation_seeds
        .iter_mut()
        .for_each(|seed| seed[0] ^= 0x5a);
    seal(&mut witness);
    witness
}

/// The same notes to another destination: the proof of one must not pay the other.
fn other_exit<const N: usize>() -> ExitWitness<N> {
    let mut witness = exit_fixture::<N>();
    witness.statement.destination[7] ^= 1;
    witness
}

/// Lowers an instance and states whether its relation holds.
pub(super) fn holds(instance: Instance) -> (Witnessed, bool) {
    let witnessed = witnessed_from(instance.assignment);
    let holds = witnessed.row_violation.is_none()
        && witnessed.component_violations.is_empty()
        && witnessed.public == instance.public;
    (witnessed, holds)
}
