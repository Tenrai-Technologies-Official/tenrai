# TSP-2 zero-knowledge construction

The Q1 Circle-STARK combines DEEP-ALI, lifted Merkle commitments, FRI and
LogUp. Its zero-knowledge construction uses two out-of-domain points,
two lookup instances and salted trace commitments. The release verifier
accepts the Q1 profile and its pinned circuit keys.

The [simulator](#6-simulator) states the assumptions and the blinding needed
for each opening.

## 1. Notation

- `M`: the log size of the largest trace, the degree bound of every lifted column; `M = 19` for the transfer.
  `P_k`: circle polynomials with `2^k` coefficients. `H_k`: the trace domain (canonic coset) of size `2^k`, `w_k` its
  step; `H = H_M`, `w = w_M`.
- `d = 2`: the shared constraint log degree of all components; `Q` lies in `P_{M+d}`.
- `f_1(p) = pi^{M-2}(p).x`, `f_{l+1} = 2 f_l^2 - 1`: the split factors of parts of log size `M - 1`;
  `P_M = P_{M-1} + f_1 P_{M-1}` (the `split_at_mid` identity).
- `t = 151` FRI queries, `s = 2` out-of-domain (OODS) points and `I = 2` LogUp instances.
- `O_c`: the mask offsets of column `c`, always including `0`; `o_c = |O_c|`.
- `F = 4 s + t = 159`: functionals per offset of an M31 column.
- `sigma`: the Frobenius `x -> x^p` of QM31 over M31, order 4. A column has M31 coefficients, so `c(sigma z) = sigma(c(z))`.
- A LogUp denominator of a tuple `[rel, a, 0, 0, 0, 0]` is `rel + alpha a - z = alpha (a + y)` with the **lookup
  parameter** `y = (rel - z) / alpha` of its instance and relation.

## 2. The transcript of Q1

| # | Prover sends | Then the challenge |
| --- | --- | --- |
| 0 | statement label, profile words (version, rounds, blinding sizes and address groups), FRI parameters, trace log sizes, public outputs are mixed | |
| 1 | preprocessed root (public), salted base root | |
| 2 | interaction nonce, 20 bits | Two independent lookup challenges `(z_I, alpha_I)`. Degenerate challenges trigger a fresh proof seed. |
| 3 | 7 + 7 claimed sums, salted interaction root | |
| 4 | composition nonce, 13 bits | batching coefficient `beta` |
| 5 | salted composition root: 8 parts of 4 coordinates, 4 mask columns | |
| 6 | OODS nonce, 16 bits | points `z_1, z_2` |
| 7 | every column at its mask offsets around `z_1` and `z_2`; parts at `z_1, z_2`; mask at `z_1` only | |
| 8 | batching nonce, 26 bits | Independent coefficients for ordinary terms. The four mask terms use `gamma` times the QM31 basis. |
| 9 | per fold: nonce (25, 21, 17, 13, 9 bits), then the layer root | folding challenge |
| 10 | last layer, query nonce, 26 bits | 151 query positions |
| 11 | queried values, salts, Merkle siblings, FRI witnesses | |

## 3. Construction

The transcript binds the sizes defined in [`native/blinding.rs`](../../crates/tsp2/circuits/src/native/blinding.rs).

**Z1, column blinding.** Every private column receives blinding rows on which all constraints are off: base rows with
uniform M31 cells, and pairs of rows whose fraction has numerator `sign * R` with `R` from fresh cells, on a reserved
address at or above `2^30` that no wire has. In Q1 the two rows of a pair are adjacent, `(l, l + 1)`, and the kept
pairs of a component share `K` addresses, pair `j` using address `A + (j mod K)`; every looked-up value of a pair is 0,
so that all pair denominators are public. The byte table has no separate base rows: its reserved entries carry
multiplicities `m` and `-m`, under a relation of their own that no range or xor row looks up.

The transfer circuit uses these trace sizes and blinding parameters.

| Component | Rows | Base rows | Pairs | Address groups | Cells of `R` | Claim pairs |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| Gate | 2^19 | 160 | 1,280 | 4 | 2 (CM31) | 4 |
| Range | 2^18 | 160 | 2,560 | 8 | 1 (M31) | 8 |
| XOR | 2^14 | 160 | 1,282 | 2 | 4 (QM31) | 2 |
| Byte table | 2^17 | 0 | 2,897 | 9 | 1 (M31) | 8 |
| SHA-512 | 2^17 | 960 | 643 | 2 | 4 per batch, 4 batches | 1 |
| Keccak-f[1600] | 2^18 | 1,760 | 643 | 2 | 4 per batch, 9 batches | 1 |
| Sink (Z3) | 2^11 | 160 | 640 | 2 | 4 (QM31) | 0 |

The [rank conditions](#5-rank-conditions) give these minimum sizes for `F = 159`.

| Requirement | Count | Q1 |
| --- | ---: | ---: |
| Base rows of a column with one offset | `F + 1` = 160 | 160 |
| SHA-512 base rows, bit columns at 6 offsets | `6 F + 1` = 955 | 960 |
| Keccak base rows, theta columns at 11 offsets | `11 F + 1` = 1,750 | 1,760 |
| Pairs per group of a running sum (offsets 0 and -1) | `2 F + 1` = 319 | 319 |
| Pairs per group of a batch column or of the table's base column | `2 F + 1` = 319 | 321 |
| Groups: M31, CM31, QM31 cells over two instances | `4 I / e` = 8, 4, 2 | 8, 4, 2 |
| Groups of the table, whose cells also fill its base column | `4 I + 1` = 9 | 9 |
| Claim cells per component | `4 I` = 8 M31 | 8 |

`GateProfile::validate` checks the configured sizes and address groups against
the query schedule through `Blinding::check_covers`.

**Z2, composition parts.** Split `Q` into `2^{d+1} = 8` parts of log size `M - 1`, one level more than the degree
requires, and commit them in `P_M`. Add a uniform element of the span of these kernel vectors of the reconstruction
map, with independent uniform `S, T, U` of 256 coefficients each, per group and coordinate polynomial:

| Level | Kernel vector on the parts of one group |
| --- | --- |
| 1 | `(-f_1 S, S)` |
| 2 | `(T, -2 f_1 T, T, 0)` |
| 3 | `(U, 0, 2U, -4 f_1 U, U, 0, 0, 0)` |

Each entry stays in `P_M` because `f_1 P_{M-1} ⊂ P_M`; the identities follow from `f_{l+1} = 2 f_l^2 - 1`. The verifier
reconstructs `Q(z)` with part log size `M - 1`. Soundness: a cheating prover's reconstructed `Q*` has degree below
`2^{M+d+2}`, so the OODS check errs with probability at most `2^{M+d+2} / |QM31|` per point.

**Z3, claimed sums.** In each component the removed row of its last `k` pairs looks up a reserved claim address instead
of its pair's address (in Q1 one claim address per component; the converted pairs keep distinct added addresses). The
pair then adds `R (1/d(a) - 1/d(c))` to the component's claimed sum in every instance. A sink component holds the
opposite fractions, with the value and the cells of `R` copied from the component. Every claimed sum except the sink's is
uniform; the sink's follows from the public total. Soundness: all numerators are committed before the lookup challenges.
Reserved gate addresses occur only in blinding rows and the sink, as every gate lookup reads its address from a preprocessed
column; the reserved table entries and their claims carry the table's blinding relation, which no lookup with prover-chosen
coordinates uses. Cancelling anything else with them is a nonzero rational identity in the challenge.

**Z4, FRI masking.** A uniform QM31 polynomial `R` in `P_M` is committed as four extra columns of the composition tree,
sampled at `z_1` only, added to the FRI batch and excluded from the reconstruction. It is committed before the OODS points
and the batching coefficients. Under independent batching its four terms share one coefficient `gamma` times the QM31
basis, so that they add up to `gamma R`; four independent coefficients would fail to span QM31 with probability about
`2^-31`, and the batch would lose its mask.

**Z5, Merkle hiding.** Every leaf of the base, interaction and composition trees hashes nine salt words (279 bits) after
its values. The salts are a SHAKE256 pseudorandom function of a per-proof secret seed, the tree and the leaf, computed in
blocks of 64 leaves and never stored. The preprocessed tree holds public data. The FRI layer trees hold values of a
uniformly distributed codeword (Z4) and stay unsalted.

**Randomness.** The prover derives blinding values, randomizers, masks and salt
seeds from one 32-byte operating-system seed using labelled SHAKE256. Rejection
sampling gives uniform M31 elements. Dropping the tree salts zeroizes their
seeds. For witness handling, rely on the prover process's memory isolation.

## 4. Q1 profile requirements

Each cumulative LogUp batch needs its own blinding numerator. SHA-512 and
Keccak use separate cells per batch. In the XOR component, 638 pairs blind
the last batch through the `native_xor_running_sign` slot. The other 642 kept
pairs blind the first batch. The two sets give the block-triangular rank
argument in [section 5](#5-rank-conditions). Both batches hold three
fractions at the same constraint degree.

The [release prover](../../crates/tsp2/circuits/src/native/gates/release.rs)
uses Q1 with a fresh operating-system seed and verifies its output locally.
The [release verifier](../../crates/tsp2/verifier/src/native/gates/release.rs)
requires the Q1 tag, matching circuit key and blinding layout.
`GateProfile::validate` checks the XOR slot, address groups, LogUp instances
and row counts.

## 5. Rank conditions

Write `w_x(l)` for the barycentric weight of logical row `l` at a point `x`: the evaluation at `x` of the Lagrange basis
function of the row's domain point `P_l = P_0 + l w`. For stwo's canonic cosets,

`w_x(l) = A(x) B(l) / v(x - P_l)`, `v(p) = p.y / (1 + p.x)`,

with `A(x) = Z_H(x) != 0` for `x` outside `H` and `B(l) != 0`. As a function of the point `p`, `1 / v(x - p)` is
`cot((theta_x - theta_p) / 2)`: on the circle, a curve of genus 0, it has one simple pole, at `p = x`. Two facts used below:

- **Translation.** The interpolation space of `H` is invariant under the translation by `w`, and `H` is, so
  `w_x(l + 1) = w_{x - w}(l)`.
- **Conjugates.** An opened QM31 value of an M31 column is four M31 functionals; over QM31 their span is that of the values
  at `x, sigma x, sigma^2 x, sigma^3 x`. Rank over M31 equals rank over QM31, so below a point set `Y` is closed under `sigma`
  and ranks are taken over QM31.

The revealed set of column `c` is `X_c = { z_i w^k, q_j w^k : i <= s, j <= t, k in O_c }`, with the four conjugates of each OODS
point. A shifted query point is never opened, but `Q(q_j)` depends on it (section 6), so all statements below include it.
Query points lie in the evaluation domain, which is disjoint from `H`; an OODS point in `H` is an excluded event. Lifted columns
of a smaller trace `H_k` are read at the doubled points `pi^{M-k}(x)`, which lie outside `H_k` by the same arguments; points that
coincide give one functional.

**Lemma 1 (base columns).** For any set `X` of `n` distinct points outside `H` and any `n + 1` distinct rows, the map
from the cells on those rows to the values on `X` is onto. *Proof.* A dependency `b` gives
`g(p) = sum_x b_x A(x) / v(x - p)`, a function of `p` on the circle with simple poles at most at the points of `X`, so at most
`n` zeros unless `g = 0`. It vanishes on `n + 1` rows (`B(l)` is a nonzero factor per row), so `g = 0`, and distinct poles give
`b = 0`. No probability is involved.

**Lemma 2 (composition parts).** At each point the 7 randomizers of a coordinate map triangularly onto the kernel of
the reconstruction: level 3 fills one direction, level 2 two, level 1 four, and the factors `f_l` are nonzero off `H`. So the parts
are uniform in that kernel on all of `X` if each randomizer, a circle polynomial in the FFT space `W` of 256 coefficients, is onto
the values at `X` for `|X| = F = 159`. *Proof that `W` is onto at any `n <= 255` distinct points.* `W` is the span of the circle FFT
basis of log size 8: all trigonometric polynomials of degree at most 127 and `sin(128 theta)`, so that `W` is the kernel of the
coefficient `kappa` of `cos(128 theta)` in the space `V` of degree at most 128 (dimension 257). Write `zeta = x + i y` (`i` lies in
CM31). An element of `V` is `zeta^-128 P(zeta)` with `deg P <= 256`, and `kappa = P_256 + P_0` (leading plus constant coefficient). A
dependency of `W` at `X` is a combination of the point evaluations that vanishes on `W`, so it is a multiple of `kappa` on `V`. The
elements of `V` vanishing on `X` are `P = Q_X R` with `Q_X = prod (zeta - zeta_x)` monic of degree `n` and `deg R <= 256 - n`; for
`n <= 255` choose `R = zeta^{256 - n}`, which gives `kappa = 1 + 0`: `kappa` is not a combination of the evaluations at `X`, so no
dependency exists. For `n = 256` it can fail (`R` constant, `Q_X(0) = -1`).
The bound is 255 and Q1 needs 159.

**Theorem R2 (LogUp columns).** Let the kept pairs of one component be split into `K` address groups as in section 3: a
group `g` has `n_g` pairs on adjacent rows `(l, l + 1)`, one public denominator per group and instance, `d_t(A + g) =
alpha_t (A + g + y_t)`, and cells `R_j` in the span of `e` basis elements `u_1, ..., u_e` of QM31, with `K e = 4 I`. Let `Y` be any
`sigma`-closed set of `n` points as above, and suppose

1. every group has `n_g >= n + 1` pairs, with `n` the number of distinct points the column family reads, and
2. **the lookup parameters `y_1, y_2` of the relation have degree 4 over M31 and are not conjugate to each other.**

Then for every query set, the map from the cells of the kept pairs to everything the interaction columns reveal at `Y` is onto.

*Proof for a running sum.* A pair at `(l, l + 1)` adds `R_j / d_t` at row `l` and removes it at row `l + 1`, so it changes the
running sum at row `l` only, by `R_j c_t(g)` with `c_t(g) = 1 / d_t(A + g)`. For coordinate `k` of instance `t` the revealed value is
`sum_g (W_g rho_g M_g^T)[y, (t, k)]`, where `rho_g` holds the `e` cells of each pair of group `g`, `W_g[y, j] = w_y(l_j)` and
`M_g[(t, k), i]` is coordinate `k` of `u_i c_t(g)`. The `4 I x K e` matrix `M = [M_1 | ... | M_K]` is square. If it is invertible, any
target `O` splits as `O = [O_1 | ... | O_K] M^T`, and Lemma 1 (condition 1) gives `rho_g` with `W_g rho_g = O_g`. `M` is invertible
exactly when no nonzero `lambda_g` in the span of the `u_i` satisfy `sum_g lambda_g / (y_t + A + g) = 0` for both `t`:

- `e = 1` (M31 cells, `K = 8`): `sum_g lambda_g / (Y + a_g) = N(Y) / D(Y)` with `N` in `M31[Y]` of degree at most 7. Roots at `y_1`
  and at `y_2` make their minimal polynomials, of degree 4 and distinct (condition 2), divide `N`, so `N = 0` and every residue
  `lambda_g` is 0.
- `e = 2` (CM31 cells, `K = 4`): the same over CM31, degree at most 3 against two distinct quadratic minimal polynomials over CM31.
- `e = 4` (QM31 cells, `K = 2`): the `2 x 2` determinant is `(a_0 - a_1)(y_1 - y_2)` divided by nonzero factors.

*Proof for a batch column*, which is read at offset 0 only. There the pair adds `R c` at row `l` and `-R c` at row `l + 1`, so by
translation its contribution at `y` is `r(y) - r(y - w)` with `r(y) = sum_j R_j c w_y(l_j)`. By Lemma 1 the values of `r` on
`Y ∪ (Y - w)`, at most `2 F` points, are free once `n_g >= 2 F + 1`; any targets at `Y` are then reached by fixing `r` on each
chain `y, y - w, y - 2w, ...` from its end (`w` has order `2^M > |Y|`, so there are no cycles). The groups then split as above.

*Proof for the byte table*, whose cells `m` fill its base column (offset 0, the batch pattern above) and its running sums (the
running pattern, with coefficient `-c_t(g)`). In terms of `R[y, g] = r_g(y)` on `Y ∪ (Y - w)`, the base column at `y` is
`sum_g (R[y, g] - R[y - w, g])` and running sum `(t, k)` at a point `x` is `-sum_g c_tk(g) R[x, g]`. With nine groups the matrix
with rows `(1, ..., 1)` and `c_tk(g)` is invertible under condition 2 (the all-ones row forces the leading coefficient of `N` to
vanish, degree at most 7 again), so each row `R[x, .]` can carry any running-sum values and any value of `sum_g R[x, g]`; the base
column then follows by the chain argument. With eight groups the base column would be a fixed combination of the running sums,
because `S(y) - S(y - w) = -c Base(y)` holds for one group.

*Joint columns.* SHA-512 and Keccak have their own cells per batch; batch column `i` depends on batches `0..i` and the running sum
on all, so the map is block-triangular with onto blocks. The xor running sum takes the 638 pairs of the last batch, its first batch
column the other 642. Base columns are filled by the base rows after the pairs (Lemma 1). Every block is onto, so the whole map is.

*Condition 2 in the protocol.* `parameters_span_blocks` checks the public
challenges for the gate and byte-table blinding relations. Degenerate
parameters occur with probability about `2^-60` per attempt. The prover
restarts with a fresh seed, so its output uses the challenge distribution
conditioned on this check. The condition is independent of the witness.
Since `y_t` is outside M31, each reserved pair and claim has a nonzero
denominator.

**Corollary Z3.** Under condition 2 the converted pairs of each component make its claimed sums uniform in both instances. For
gate (four CM31 pairs), range and table (eight M31 pairs) with one shared claim address `c`, `sum_j lambda_j (1/(Y + a_j) - 1/(Y + c))`
has a numerator whose leading coefficient cancels, so its degree is 3 or 7 against minimal polynomials of degree 2 (over CM31) or 4,
and every `lambda_j = 0`. For xor (two QM31 pairs) the determinant is a nonzero multiple of `y_1 - y_2`. For SHA-512 and Keccak (one
pair, one QM31 fraction per batch, claim address `c_b = a_b + delta`), rank below 2 would make
`(y_1 + a_b)(y_1 + a_b + delta) / ((y_2 + a_b)(y_2 + a_b + delta))` constant in `b`; a quadratic in `a_b` vanishing at four or nine
points is zero, which forces `y_1 = y_2`.

**Independence across components and columns.** The argument is block-triangular: claimed sums from the converted pairs (Z3); running
sums and batch columns from the kept pairs (R2) given the converted pairs; base columns from the base rows (Lemma 1) given all pair
cells; the sink's running sum from its own pairs given the copied cells, and the sink's base columns from its base rows.

## 6. Simulator

The honest-verifier simulator takes the public statement and the verifier's
randomness. The [simulator tests](../../crates/tsp2/circuits/src/native/gates/tests_simulator.rs)
use the production commitment scheme.

1. Fix all challenges in advance, with lookup parameters that satisfy condition 2.
2. Commit the public preprocessed columns. Commit uniform polynomials of the right sizes for every base and interaction column,
   with fresh salts.
3. Choose every claimed sum uniformly, except that the sink's in each instance completes the public total.
4. Evaluate the trace columns at their mask points around `z_1, z_2`. For each coordinate `k` and point `z`, compute `Q_k(z)`:
   `Q(sigma^j z)` is the composition formula at the conjugates of the opened values, with the challenges unchanged, and
   `sum_k e_k sigma^j(Q_k(z)) = Q(sigma^j z)` is a regular system.
5. Choose uniform parts, corrected in eight coefficients so that they reconstruct `Q_k(z)` at both points. Choose a uniform mask.
6. Run the real prover from here on: samples, batching, FRI, queries, decommitments. All columns are low degree, so it needs no
   witness.
7. In the Fiat-Shamir proof, program the random oracle to these challenges; run the proof-of-work search on the simulated
   transcript exactly as the prover does, since the search is a deterministic function of it.

**Claim.** Except for the events below, the opened values of this simulation have the same distribution as those of a real proof,
for every witness.

| Part | Real proof | Simulation | Why equal |
| --- | --- | --- | --- |
| Column values on `X_c`, and running sums at the shifted query points | uniform | uniform | Lemma 1, Theorem R2, block-triangular |
| Claimed sums | uniform, total fixed | same | Corollary Z3 |
| Parts at `z_i` | uniform subject to the reconstruction | same | Lemma 2; step 4 is the same relation |
| Parts at `q_j` | uniform subject to `Q_k(q_j)` | uniform | Lemma 2; `Q(q_j)` is uniform, as it is linear with a nonzero factor in the gate running sum at `q_j w^-1`, which R2 makes uniform and independent of everything opened |
| Mask at `z_1`, `q_j` | uniform | uniform | Z4 |
| FRI input `h` | uniform in its degree space given `h(q_j)`, `h(sigma z_1)`, `h(sigma^3 z_1)` | same | `gamma R` fills the space; those values follow from opened values, as every column has offset 0 |
| FRI layers and last layer | function of `h` and the challenges | same | same function |
| Unopened leaves, roots | differ | differ | salts, below |
| Nonces | function of the transcript prefix | same | same search |

**Excluded events.** A zero LogUp denominator for a witness tuple stops
proving. Its probability is at most `6 F_L / |QM31|`, about `2^-99` for
`F_L = 10,717,184` fractions. The mask coefficient is zero with probability
`2^-124`. The probability of an OODS point on the circle over `F_p` or in
`H` is below `2^-90`. Degenerate conjugate pairs (about `2^-61` per OODS
point) and degenerate lookup parameters are rejected. A retry uses a fresh
seed. The simulator uses the same conditioned challenge distribution. See the
[sample checks](periodicity.md#q1-check-at-each-out-of-domain-point).

**Fiat–Shamir.** In the classical random-oracle model, hiding unopened
leaves with 279-bit salts and a 256-bit seed contributes
`q_RO 2^-256` to the distinguishing bound. The BCS transformation uses
hiding commitments. Programming fails if the distinguisher has already
queried the salted transcript input. Chiesa, Manohar and Spooner
(IACR ePrint 2019/834) give a corresponding quantum hiding term of the
form `O(q_RO^2 2^-256)` under their assumptions. A QROM zero-knowledge
claim for the full transcript requires its own reduction.

**What this covers.** The private inputs are all wires of the circuit: amounts, note blindings, the authorization secret, the spend
lock, ML-KEM keys and encapsulation seeds, the capsule plaintext, Merkle paths, and every intermediate value. They reach the proof only
through committed columns. The only public output is the statement digest. The circuit shape depends on the statement alone:
`verifier_topology` builds it without values and the tests compare it for valid and invalid witnesses.
Encoded length varies with the sampled query positions and their shared
Merkle siblings. The simulator reproduces this distribution. A retry for
degenerate challenges (section 5) depends on public challenges.

**Implementation scope.** The argument covers the proof transcript. Prover
timing and memory access patterns are outside this model.

## 7. Conformance

The [circuit tests](../../crates/tsp2/circuits/src/native/gates/tests_zk.rs)
check mask rank and commitment hiding. The release tests enforce the Q1
profile and its key shape. See the
[circuit guide](../../crates/tsp2/circuits/README.md) for test commands.

## 8. Soundness impact of the blinding

The DEEP round accounts for the degree slack in Z2. Batched FRI covers
the Z4 mask columns, which are committed before the batching challenges.

Reserved Z1 and Z3 entries and the XOR slot bind their numerators before
the lookup challenges. They occur only in blinding rows and the sink.
LogUp requires their fractions to cancel. The byte table uses a separate
blinding relation for these entries. The
[security argument](security-argument.md) gives the round bounds and
accounts for prover retries through the oracle-query budget.
