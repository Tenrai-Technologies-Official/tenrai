use crate::tenq::*;

fn fixture() -> [u8; 323] {
    let mut p = [0u8; 323];
    p[0..11].copy_from_slice(b"TRAI_POW_V1");
    for i in 0..48 {
        p[OFF_CHAIN + i] = (i as u8).wrapping_mul(3).wrapping_add(1);
    }
    p[60] = 1;
    p[OFF_ALGO] = ALGORITHM_ID;
    for i in 0..48 {
        p[OFF_WORKREF + i] = 0xa5u8 ^ (i as u8);
    }
    for i in 110..OFF_NONCE {
        p[i] = (i as u8).wrapping_mul(17).wrapping_add(23);
    }
    for i in 0..32 {
        p[OFF_NONCE + i] = i as u8;
        p[OFF_EXTRANONCE + i] = (i as u8).wrapping_mul(5);
    }
    p
}

fn chain_of(p: &[u8; 323]) -> [u8; 48] {
    p[OFF_CHAIN..OFF_CHAIN + 48].try_into().unwrap()
}

fn context() -> ([u8; 323], [u8; 64], Vec<u32>, Vec<u32>) {
    let p = fixture();
    let chain = chain_of(&p);
    let es = epoch_seed(PROFILE_TEST, &chain, 7).unwrap();
    let cache = make_cache(PROFILE_TEST, &chain, 7).unwrap();
    let ds = make_dataset(PROFILE_TEST, &cache, &es).unwrap();
    (p, es, cache, ds)
}

fn fetch(ds: &[u32]) -> impl FnMut(u32, &mut [u32; ITEM_WORDS]) + '_ {
    move |i, item| {
        let b = i as usize * ITEM_WORDS;
        item.copy_from_slice(&ds[b..b + ITEM_WORDS]);
    }
}

#[test]
fn light_equals_full() {
    let (p, es, cache, ds) = context();
    for n in 0..8u8 {
        let mut q = p;
        q[OFF_NONCE] = n;
        assert_eq!(
            evaluate(PROFILE_TEST, &q, &es, &ds),
            evaluate_light(PROFILE_TEST, &q, &es, &cache)
        );
    }
}

#[test]
fn nonce_and_extranonce_bind() {
    let (p, es, _, ds) = context();
    let base = evaluate(PROFILE_TEST, &p, &es, &ds).unwrap();
    let mut q = p;
    q[OFF_NONCE] ^= 1;
    assert_ne!(base, evaluate(PROFILE_TEST, &q, &es, &ds).unwrap());
    let mut q = p;
    q[OFF_EXTRANONCE + 31] ^= 0x80;
    assert_ne!(base, evaluate(PROFILE_TEST, &q, &es, &ds).unwrap());
}

#[test]
fn foreign_algorithm_id_is_refused() {
    let (p, es, cache, ds) = context();
    let mut q = p;
    q[OFF_ALGO] = 0x02;
    assert!(evaluate(PROFILE_TEST, &q, &es, &ds).is_none());
    assert!(evaluate_light(PROFILE_TEST, &q, &es, &cache).is_none());
}

#[test]
fn invalid_inputs_are_refused() {
    let (p, es, cache, ds) = context();
    assert!(
        evaluate(0x5445_4E7F, &p, &es, &ds).is_none(),
        "unknown profile"
    );
    let mut q = p;
    q[3] ^= 1;
    assert!(
        evaluate(PROFILE_TEST, &q, &es, &ds).is_none(),
        "wrong magic"
    );
    assert!(
        evaluate(PROFILE_TEST, &p, &es, &ds[..ds.len() - 1]).is_none(),
        "short dataset"
    );
    assert!(
        evaluate_light(PROFILE_TEST, &p, &es, &cache[..cache.len() - 32]).is_none(),
        "short cache"
    );
    assert!(
        evaluate_light(PROFILE_PROD2G, &p, &es, &cache).is_none(),
        "cache of another profile"
    );
    assert!(make_dataset(PROFILE_TEST, &cache[..cache.len() - 32], &es).is_none());
    let nodes = (dataset_words(PROFILE_TEST).unwrap() / 32) as u32;
    assert!(
        dataset_node_checked(PROFILE_TEST, &cache, &es, nodes).is_none(),
        "node past the end"
    );
    assert!(dataset_node_checked(PROFILE_TEST, &cache, &es, nodes - 1).is_some());
    assert!(dataset_node_checked(0, &[], &[0; 64], 0).is_none());
}

#[test]
fn checked_epoch_boundaries() {
    assert_eq!(epoch_of_anchor_height_checked(34559), Some(0));
    assert_eq!(epoch_of_anchor_height_checked(34560), Some(1));
    assert_eq!(epoch_of_anchor_height_checked(u64::MAX), None);
}

#[test]
fn compress32_spreads_every_input_and_domain_bit() {
    let mut x = 0x0c32_5eedu64;
    let mut next = move || {
        x = splitmix64(x);
        x
    };
    let (mut total, mut words_kept, trials) = (0u32, 0u32, 2048u32);
    for _ in 0..trials {
        let mut inw = [0u32; 32];
        for w in inw.iter_mut() {
            *w = next() as u32;
        }
        let (d0, d1) = (next(), next());
        let mut base = [0u32; 32];
        compress32(&inw, d0, d1, &mut base);
        let bit = (next() % (1024 + 128)) as usize;
        let (mut i2, mut e0, mut e1) = (inw, d0, d1);
        match bit {
            0..=1023 => i2[bit / 32] ^= 1 << (bit % 32),
            1024..=1087 => e0 ^= 1 << (bit - 1024),
            _ => e1 ^= 1 << (bit - 1088),
        }
        let mut out = [0u32; 32];
        compress32(&i2, e0, e1, &mut out);
        total += out
            .iter()
            .zip(&base)
            .map(|(a, b)| (a ^ b).count_ones())
            .sum::<u32>();
        words_kept += out.iter().zip(&base).filter(|(a, b)| a == b).count() as u32;
    }
    let mean = total as f64 / trials as f64;
    assert!(
        (500.0..524.0).contains(&mean),
        "mean {mean} of 1024 output bits"
    );
    assert_eq!(
        words_kept, 0,
        "an output word that one flipped bit left unchanged"
    );
}

#[test]
fn the_target_compare_is_inclusive_and_big_endian() {
    let mut v = [0u8; 32];
    v[0] = 0x12;
    v[31] = 0x40;
    assert!(meets_target(&v, &v));
    let mut t = v;
    t[31] = 0x3f;
    assert!(!meets_target(&v, &t));
    t[31] = 0x41;
    assert!(meets_target(&v, &t));
    let mut t = v;
    t[0] = 0x11;
    t[31] = 0xff;
    assert!(!meets_target(&v, &t), "the first byte weighs most");
}

#[test]
fn epochs_rotate_cache_templates_and_values() {
    let p = fixture();
    let chain = chain_of(&p);
    let (e7, e8) = (
        epoch_seed(PROFILE_TEST, &chain, 7).unwrap(),
        epoch_seed(PROFILE_TEST, &chain, 8).unwrap(),
    );
    assert_ne!(templates(&e7), templates(&e8));
    let (c7, c8) = (
        make_cache(PROFILE_TEST, &chain, 7).unwrap(),
        make_cache(PROFILE_TEST, &chain, 8).unwrap(),
    );
    assert_ne!(c7, c8);
    assert_ne!(
        evaluate_light(PROFILE_TEST, &p, &e7, &c7),
        evaluate_light(PROFILE_TEST, &p, &e8, &c8)
    );
}

#[test]
fn templates_keep_exact_counts_and_distinct_registers() {
    let (_, es, _, _) = context();
    let t = templates(&es);
    let mut counts = [0u32; 16];
    for tpl in &t {
        let mut written = [false; 16];
        for ins in tpl {
            counts[ins.op as usize] += 1;
            assert!(ins.dst != ins.a && ins.dst != ins.b && ins.a != ins.b);
            assert!((1..=31).contains(&ins.rot) && ins.imm & 1 == 1);
            written[ins.dst as usize] = true;
        }
        assert!(written[4..].iter().all(|&w| w));
        assert!(reads_item(tpl));
    }
    assert!(
        counts
            .iter()
            .all(|&c| c as usize == TEMPLATES * TEMPLATE_OPS / 16)
    );
}

#[test]
fn every_register_and_scratchpad_word_reaches_the_value() {
    let (p, es, _, ds) = context();
    let mask = profile(PROFILE_TEST).unwrap().item_mask();
    let rounds = profile(PROFILE_TEST).unwrap().rounds;
    let base = finish(PROFILE_TEST, &run_rounds(rounds, &p, &es, mask, fetch(&ds)));
    assert_eq!(Some(base), evaluate(PROFILE_TEST, &p, &es, &ds));
    for lane in [0usize, 13, 31] {
        for reg in 0..REGS {
            let mut st = run_rounds(rounds, &p, &es, mask, fetch(&ds));
            st.r[lane][reg] ^= 1 << ((reg + lane) % 32);
            assert_ne!(
                finish(PROFILE_TEST, &st),
                base,
                "lane {lane} register {reg}"
            );
        }
    }
    for word in [0usize, 31, 32, 517, 1023] {
        let mut st = run_rounds(rounds, &p, &es, mask, fetch(&ds));
        st.scratch[word] ^= 0x8000_0001;
        assert_ne!(finish(PROFILE_TEST, &st), base, "scratchpad word {word}");
    }
    let mut st = run_rounds(rounds, &p, &es, mask, fetch(&ds));
    st.seed[63] ^= 1;
    assert_ne!(finish(PROFILE_TEST, &st), base, "seed");
    let st = run_rounds(rounds, &p, &es, mask, fetch(&ds));
    assert_ne!(finish(PROFILE_BENCH, &st), base, "profile");
}

#[test]
fn every_op_is_a_bijection_of_the_destination() {
    let mut x = 0x1234_5678_9abc_def0u64;
    for code in 0..16 {
        for _ in 0..64 {
            x = splitmix64(x);
            let (y, z, m, rot) = (
                x as u32,
                (x >> 32) as u32,
                splitmix64(x) as u32,
                1 + (x % 31) as u32,
            );
            let mut seen = std::collections::HashSet::new();
            for v in 0..4096u32 {
                assert!(
                    seen.insert(op(code, v.wrapping_mul(0x9e37_79b9), y, z, m, rot)),
                    "op {code}"
                );
            }
        }
    }
}

#[test]
fn an_item_equals_its_nodes_one_by_one() {
    let (_, es, cache, ds) = context();
    let p = profile(PROFILE_TEST).unwrap();
    for item in [0u32, 7, 4095] {
        let mut lockstep = [0u32; ITEM_WORDS];
        dataset_item(&p, &cache, &es, item, &mut lockstep);
        let at = item as usize * ITEM_WORDS;
        assert_eq!(&lockstep[..], &ds[at..at + ITEM_WORDS]);
        for k in 0..ITEM_NODES {
            let mut node = [0u32; 32];
            dataset_node(
                &p,
                &cache,
                &es,
                item * ITEM_NODES as u32 + k as u32,
                &mut node,
            );
            assert_eq!(&lockstep[k * 32..k * 32 + 32], &node[..]);
        }
        let mut more = [0u32; ITEM_WORDS];
        item_reads(&cache, &es, item, 64, &mut more);
        let mut node = [0u32; 32];
        dataset_node_reads(&cache, &es, item * ITEM_NODES as u32, 64, &mut node);
        assert_eq!(&more[..32], &node[..]);
        assert_ne!(more, lockstep, "the read count is part of the node");
    }
}

#[test]
fn the_midstate_and_a_counter_give_the_attempt_seed() {
    let p = fixture();
    let mut base = p;
    base[OFF_NONCE..OFF_NONCE + 8].fill(0);
    let (mid, last) = attempt_midstate(&base);
    for counter in [0u64, 1, 0x1234_5678_9abc_def0, u64::MAX] {
        let mut gpu = mid;
        for (lane, word) in gpu.iter_mut().zip(last) {
            *lane ^= word;
        }
        gpu[0] ^= (counter & 0xffff) << 48;
        gpu[1] ^= counter >> 16;
        keccakf(&mut gpu);
        let mut pre = base;
        pre[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&counter.to_le_bytes());
        let mut x = Xof::new(b"TENRAI/TENQ/ATTEMPT");
        x.absorb(&pre);
        let seed = x.squeeze::<64>();
        let words: Vec<u8> = gpu[..8].iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(words, seed, "counter {counter}");
    }
}

#[test]
fn cshake256_matches_sp800_185() {
    let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut s = Xof::cshake(b"", b"Email Signature");
    s.absorb(&[0, 1, 2, 3]);
    assert_eq!(
        hex(&s.squeeze::<64>()),
        "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd164020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c"
    );
    let mut s = Xof::cshake(b"", b"Email Signature");
    s.absorb(&(0..200u32).map(|b| b as u8).collect::<Vec<_>>());
    assert_eq!(
        hex(&s.squeeze::<64>()),
        "07dc27b11e51fbac75bc7b3c1d983e8b4b85fb1defaf218912ac86430273091727f42b17ed1df63e8ec118f04b23633c1dfb1574c8fb55cb45da8e25afb092bb"
    );
}

#[test]
fn shake256_matches_fips202() {
    let mut s = Xof::new(b"");
    let v = s.squeeze::<32>();
    let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    );
}

#[test]
fn oversized_word_allocations_fail_without_panicking() {
    assert!(zeroed_words(usize::MAX).is_none());
    assert!(zeroed_words(isize::MAX as usize).is_none());
}
