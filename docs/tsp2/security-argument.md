# TSP-2 Q1 security model

Q1 proves the relation for the exact public statement under a circuit-specific
verifier key. All statements use SHAKE256 domain separation and the Q1
transcript. The [parameters](security-parameters.md) pin the challenge,
grinding and query schedule.

## Soundness

The reduction uses the Circle-STARK low-degree argument on a single lifted
domain. The DEEP check evaluates the composition at two independent
out-of-domain points. [Periodicity checks](periodicity.md#q1-check-at-each-out-of-domain-point) tie the
lifted openings to their component domains at both points. Two independent
LogUp instances bind the lookup sums. The prover commits before the verifier
derives each corresponding challenge.

The round bounds use the S-two DEEP theorem and the FRI unique-decoding
analysis below half the code distance. The verifier binds the leaf layout,
canonical field elements, query positions and the full transcript. Terminal
degree and folding checks use the same profile as the prover.

The transfer circuit's weakest round has an error bound of about
`2^-128.09`, including grinding. Overall forgery bounds also depend on the
oracle-query budget and the assumptions below. Reproduce the calculation with
`python3 crates/tsp2/circuits/tools/q1_security.py q1`.

## Random-oracle assumptions

The classical analysis treats SHAKE256 as a random oracle. The quantum
calculation uses the corresponding quantum model and the public-coin
Fiat–Shamir reduction of Chiesa, Di, Hu and Zheng (IACR ePrint 2025/2166,
Theorems 6.9, 8.3 and 11.3). For a round with `g` grinding bits, the reduction
includes an independent `g`-bit string that must be zero alongside the
challenge. The round error in this model includes a factor of `2^-g`.
The low-degree bounds and Merkle commitment assumptions then enter the
oracle-query calculation.

## Zero knowledge

The [zero-knowledge specification](zk-protocol-spec.md) gives the mask rank
conditions and simulator. Q1 blinds the committed trace, lookup sums and
composition. Salts hide committed leaves under the stated Merkle
random-oracle assumptions. The proof's public statement, resource use and
transparent bridge effects remain visible.

## Encoding and conformance

The pinned circuit layout and query shapes bound proof size. The parser
limits allocations and requires the entire encoding to be consumed.
The [layout reader](../../crates/tsp2/circuits/tools/proof_layout.py) inspects
encoded proofs. The [size bound tool](../../crates/tsp2/circuits/tools/proof_size_bound.py)
derives the encoding bound.

The node API reports `internally_qualified` for the pinned circuit, keys and
limits. The `complete` status additionally requires independent review.
See the [circuit guide](../../crates/tsp2/circuits/README.md) for qualification
commands.
