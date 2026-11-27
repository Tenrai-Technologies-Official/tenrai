use stwo::{
    core::{
        channel::Channel,
        circle::{CirclePoint, SECURE_FIELD_CIRCLE_GEN},
        fields::{
            cm31::CM31,
            m31::M31,
            qm31::{QM31, SecureField},
        },
        pcs::{
            TreeVec,
            quotients::{
                PointSample, batched_term_count, build_samples_with_randomness_and_periodicity,
                fri_answers,
            },
        },
        poly::circle::CanonicCoset,
        utils::bit_reverse_index,
    },
    prover::{
        backend::cpu::{CpuCircleEvaluation, CpuCirclePoly},
        poly::BitReversedOrder,
    },
};

/// The lifted domain of the examples: `2^6` points.
const LIFTING_LOG_SIZE: u32 = 6;
/// A column one level below the lifting height, so its lifted word repeats under an element of
/// order two.
const COLUMN_LOG_SIZE: u32 = 5;
/// Coefficients of the lifted polynomials, rate 1/4 on the lifted domain.
const LOG_DEGREE: u32 = 4;

fn period() -> CirclePoint<M31> {
    CanonicCoset::new(LIFTING_LOG_SIZE)
        .step()
        .repeated_double(COLUMN_LOG_SIZE)
}

#[test]
fn every_column_with_several_samples_gets_a_periodicity_sample() {
    let sample = |k: u128, value: u32| PointSample {
        point: SECURE_FIELD_CIRCLE_GEN.mul(k),
        value: SecureField::from(M31::from(value)),
    };
    let samples = TreeVec(vec![vec![
        vec![sample(11, 1)],
        vec![sample(12, 2), sample(13, 3)],
        vec![sample(14, 4), sample(15, 5), sample(16, 6)],
        vec![
            sample(17, 7),
            sample(18, 8),
            sample(19, 9),
            sample(20, 10),
            sample(21, 11),
            sample(22, 12),
        ],
    ]]);
    let sizes = vec![[COLUMN_LOG_SIZE; 4].into_iter()];
    let coefficient = SecureField::from(M31::from(3_u32));
    let built = build_samples_with_randomness_and_periodicity(
        &samples,
        sizes,
        LIFTING_LOG_SIZE,
        1,
        coefficient,
    );
    let counts: Vec<usize> = built[0].iter().map(Vec::len).collect();
    assert_eq!(counts, [1, 3, 4, 7]);
    for (column, original) in built[0].iter().zip(&samples[0]).skip(1) {
        let last = original.last().expect("the column is sampled");
        assert_eq!(column[0].0.point, last.point + period().into_ef());
        assert_eq!(column[0].0.value, last.value);
        for (built, original) in column[1..].iter().zip(original) {
            assert_eq!(
                (built.0.point, built.0.value),
                (original.point, original.value)
            );
        }
    }
}

/// Around two out-of-domain points a column's samples split into a group per point, and each group
/// gets a periodicity sample at its last point, in group order. A column whose samples do not split
/// keeps one at its last sample; a column sampled once gets none.
#[test]
fn each_out_of_domain_point_gets_a_periodicity_sample() {
    let sample = |k: u128, value: u32| PointSample {
        point: SECURE_FIELD_CIRCLE_GEN.mul(k),
        value: SecureField::from(M31::from(value)),
    };
    let samples = TreeVec(vec![vec![
        vec![sample(11, 1)],
        vec![sample(12, 2), sample(13, 3)],
        vec![sample(14, 4), sample(15, 5), sample(16, 6)],
        vec![
            sample(17, 7),
            sample(18, 8),
            sample(19, 9),
            sample(20, 10),
            sample(21, 11),
            sample(22, 12),
        ],
    ]]);
    let sizes = vec![[COLUMN_LOG_SIZE; 4].into_iter()];
    let coefficient = SecureField::from(M31::from(3_u32));
    let built = build_samples_with_randomness_and_periodicity(
        &samples,
        sizes,
        LIFTING_LOG_SIZE,
        2,
        coefficient,
    );
    let counts: Vec<usize> = built[0].iter().map(Vec::len).collect();
    assert_eq!(counts, [1, 4, 4, 8]);
    assert_eq!(batched_term_count(&[1, 2, 3, 6], 2), 17);
    let checked: [&[usize]; 4] = [&[], &[0, 1], &[2], &[2, 5]];
    for ((column, original), checked) in built[0].iter().zip(&samples[0]).zip(checked) {
        for (built, &index) in column.iter().zip(checked) {
            assert_eq!(built.0.point, original[index].point + period().into_ef());
            assert_eq!(built.0.value, original[index].value);
        }
        for (built, original) in column[checked.len()..].iter().zip(original) {
            assert_eq!(
                (built.0.point, built.0.value),
                (original.point, original.value)
            );
        }
    }
}

/// A sample point whose `y` lies in CM31 defines no complex-conjugate line. The verifier refuses
/// it with an error; a release build would abort at the assertion of the line instead.
#[test]
fn a_sample_point_with_y_in_cm31_is_refused_without_a_panic() {
    let point = CanonicCoset::new(LIFTING_LOG_SIZE).step().into_ef();
    let samples = TreeVec(vec![vec![vec![PointSample {
        point,
        value: SecureField::from(M31::from(1_u32)),
    }]]]);
    let answers = fri_answers(
        TreeVec(vec![vec![LIFTING_LOG_SIZE]]),
        samples,
        SecureField::from(M31::from(3_u32)),
        &[0],
        TreeVec(vec![vec![vec![M31::from(1_u32)]]]),
        LIFTING_LOG_SIZE,
        1,
    );
    assert!(answers.is_err());
}

/// A channel whose every draw is one chosen element, for a draw of a point with a chosen `t`.
#[derive(Clone, Debug)]
struct FixedDraw(SecureField);

impl Default for FixedDraw {
    fn default() -> Self {
        Self(SecureField::from(M31::from(0_u32)))
    }
}

impl Channel for FixedDraw {
    const BYTES_PER_HASH: usize = 32;

    fn verify_pow_nonce(&self, _: u32, _: u64) -> bool {
        true
    }

    fn mix_u32s(&mut self, _: &[u32]) {}

    fn mix_felts(&mut self, _: &[SecureField]) {}

    fn mix_u64(&mut self, _: u64) {}

    fn draw_secure_felt(&mut self) -> SecureField {
        self.0
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        vec![self.0; n_felts]
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        vec![0; 8]
    }
}

/// A draw `t` with `1 + t^2 = 0` maps to no point. The verifier's draw says so instead of dividing
/// by zero, and every other draw gives the point it gave before.
#[test]
fn a_draw_that_maps_to_no_point_is_refused_without_a_panic() {
    let zero = CM31::from_u32_unchecked(0, 0);
    let i = QM31(CM31::from_u32_unchecked(0, 1), zero);
    assert!(CirclePoint::<SecureField>::try_get_random_point(&mut FixedDraw(i)).is_none());
    assert!(CirclePoint::<SecureField>::try_get_random_point(&mut FixedDraw(-i)).is_none());
    let t = QM31(
        CM31::from_u32_unchecked(3, 1),
        CM31::from_u32_unchecked(4, 1),
    );
    let point = CirclePoint::<SecureField>::try_get_random_point(&mut FixedDraw(t))
        .expect("the draw maps to a point");
    assert_eq!(
        point,
        CirclePoint::<SecureField>::get_random_point(&mut FixedDraw(t))
    );
    assert_eq!(
        point.x * point.x + point.y * point.y,
        SecureField::from(M31::from(1_u32))
    );
}

fn interpolate(values: &[M31]) -> CpuCirclePoly {
    let domain = CanonicCoset::new(LIFTING_LOG_SIZE).circle_domain();
    CpuCircleEvaluation::<M31, BitReversedOrder>::new(domain, values.to_vec()).interpolate()
}

fn is_low_degree(values: &[M31]) -> bool {
    interpolate(values).coeffs[1 << LOG_DEGREE..]
        .iter()
        .all(|coefficient| *coefficient == M31::from(0_u32))
}

/// Section B of docs/tsp2/periodicity.md: a periodic word whose closest codewords are not periodic.
#[test]
fn a_periodic_word_has_a_non_periodic_proximate_beyond_half_the_distance() {
    let domain = CanonicCoset::new(LIFTING_LOG_SIZE).circle_domain();
    let n = 1_usize << LIFTING_LOG_SIZE;
    let points: Vec<CirclePoint<M31>> = (0..n)
        .map(|index| domain.at(bit_reverse_index(index, LIFTING_LOG_SIZE)))
        .collect();
    let zeta = period();
    let partner: Vec<usize> = (0..n)
        .map(|index| {
            points
                .iter()
                .position(|point| *point == points[index] + zeta)
                .expect("closed domain")
        })
        .collect();

    // Four roots in distinct fibres; `r` vanishes on their fibres and changes sign under `zeta`.
    let mut roots: Vec<usize> = Vec::new();
    for index in 0..n {
        if roots.len() < 4 && roots.iter().all(|&root| partner[root] != index) {
            roots.push(index);
        }
    }
    let r = |point: CirclePoint<M31>| {
        roots.iter().fold(point.y, |acc, &root| {
            acc * (points[root].x * point.y - points[root].y * point.x)
        })
    };
    let periodic = |point: CirclePoint<M31>| point.double().x * M31::from(3_u32) + M31::from(5_u32);
    let proximate: Vec<M31> = points
        .iter()
        .map(|&point| periodic(point) + r(point))
        .collect();
    let periodic_values: Vec<M31> = points.iter().map(|&point| periodic(point)).collect();
    assert!(
        is_low_degree(&proximate),
        "the proximate is a codeword of rate 1/4"
    );
    assert!(is_low_degree(&periodic_values));
    assert!(
        (0..n).any(|index| proximate[index] != proximate[partner[index]]),
        "the proximate is not periodic"
    );

    let in_fibre_of_root = |index: usize| {
        roots
            .iter()
            .any(|&root| root == index || partner[root] == index)
    };
    let word: Vec<M31> = (0..n)
        .map(|index| {
            let source = if in_fibre_of_root(index) {
                index
            } else {
                index.min(partner[index])
            };
            proximate[source]
        })
        .collect();
    assert!(
        (0..n).all(|index| word[index] == word[partner[index]]),
        "the committed word is periodic"
    );

    let agreement = (0..n)
        .filter(|&index| word[index] == proximate[index])
        .count();
    let shifted_agreement = (0..n)
        .filter(|&index| word[index] == proximate[partner[index]])
        .count();
    assert_eq!((agreement, shifted_agreement), (36, 36));
    let distance = (n - agreement) as f64 / n as f64;
    let rate = 0.25_f64;
    assert!(
        distance > (1.0 - rate) / 2.0,
        "beyond the unique decoding radius"
    );
    assert!(distance < 1.0 - rate.sqrt(), "inside the Johnson radius");

    // The periodicity sample catches the non-periodic proximate at a random point and passes the
    // periodic one.
    let y = SECURE_FIELD_CIRCLE_GEN.mul(0x1234_5678_9abc_def0);
    let shifted = y + zeta.into_ef();
    let proximate = interpolate(&proximate);
    assert_ne!(proximate.eval_at_point(shifted), proximate.eval_at_point(y));
    let periodic = interpolate(&periodic_values);
    assert_eq!(periodic.eval_at_point(shifted), periodic.eval_at_point(y));
}
