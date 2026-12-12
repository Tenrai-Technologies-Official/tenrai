//! W16 study: what the coin cache's bucket commitments cost per update round, per full check and in bytes, for
//! the layout of today, the table clustered by bucket (option B), a stored row hash read from a covering index
//! (option C), a sparse Merkle tree inside each bucket (an incremental authenticated tree) and the row hashes
//! in a table of their own ordered by bucket (C beside the rows). Every layout keeps ordered SHA-384
//! commitments; none uses an accumulator. Runs only on purpose, for example
//! `TENRAI_W16_ROWS=4000000 TENRAI_W16_DIR=/srv/w16 <test binary> w16_ --ignored --nocapture --test-threads=1`.
use rusqlite::{Connection, OptionalExtension, Statement, params};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;
use tenrai_primitives::sha384_domain_hash;

const SLOT_BITS: u32 = 12;
const ROUNDS: usize = 40;
const ADDED: u64 = 150;
const REMOVED: u64 = 50;

#[derive(Clone, Copy, Debug)]
enum Layout {
    Today,
    Clustered,
    RowHash,
    Tree,
    SideTable,
}

struct Row {
    point: Vec<u8>,
    amount: [u8; 16],
    address: String,
    lock: [u8; 40],
    path: [u8; 9],
    height: [u8; 8],
    source: String,
}

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn row(i: u64) -> Row {
    let mut point = Vec::with_capacity(56);
    for k in 0..7 {
        point.extend_from_slice(&mix(i.wrapping_mul(8).wrapping_add(k)).to_be_bytes());
    }
    point.truncate(52);
    let mut amount = [0; 16];
    amount[8..].copy_from_slice(&(150_000_000 + mix(i) % 1_000).to_be_bytes());
    // Most outputs belong to one address, as in the pool wallet's 41.
    let owner = if mix(i ^ 0xADD).is_multiple_of(50) {
        mix(i) % 40 + 1
    } else {
        0
    };
    let address = format!("trai1qyq{owner:0>58}");
    let mut lock = [0; 40];
    lock[..8].copy_from_slice(&owner.to_be_bytes());
    let mut path = [0; 9];
    path[5..].copy_from_slice(&u32::try_from(owner).unwrap_or(0).to_be_bytes());
    let height = (390_000 + i / 3_000).to_be_bytes();
    let source = format!("{{\"Coinbase\":{{\"height\":{}}}}}", 390_000 + i / 3_000);
    Row {
        point,
        amount,
        address,
        lock,
        path,
        height,
        source,
    }
}

fn keyed(point: &[u8]) -> u32 {
    let hash = sha384_domain_hash(b"W16/BUCKET", &[point]);
    u32::from_be_bytes([hash.0[0], hash.0[1], hash.0[2], hash.0[3]])
}
/// Bucket bits: 16 as in the wallet, or fewer through `TENRAI_W16_BUCKET_BITS` so a smaller table gives
/// each bucket as many rows as a larger cache does.
fn bucket_bits() -> u32 {
    static BITS: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *BITS.get_or_init(|| {
        std::env::var("TENRAI_W16_BUCKET_BITS")
            .ok()
            .and_then(|text| text.parse().ok())
            .filter(|bits| (4..=16).contains(bits))
            .unwrap_or(16)
    })
}
fn bucket(point: &[u8]) -> u32 {
    keyed(point) >> (32 - bucket_bits())
}
fn slot(point: &[u8]) -> u32 {
    (keyed(point) >> (32 - bucket_bits() - SLOT_BITS)) & ((1 << SLOT_BITS) - 1)
}
fn row_hash(row: &Row) -> [u8; 48] {
    sha384_domain_hash(
        b"W16/ROW",
        &[
            &row.point,
            &row.amount,
            row.address.as_bytes(),
            &row.lock,
            &row.path,
            &row.height,
            row.source.as_bytes(),
        ],
    )
    .0
}
/// Today's cost per row: the source goes through its JSON form again before it is hashed.
fn decoded_hash(row: &Row) -> [u8; 48] {
    let source: serde_json::Value = serde_json::from_str(&row.source).unwrap();
    let source = serde_json::to_vec(&source).unwrap();
    sha384_domain_hash(
        b"W16/ROW",
        &[
            &row.point,
            &row.amount,
            row.address.as_bytes(),
            &row.lock,
            &row.path,
            &row.height,
            &source,
        ],
    )
    .0
}
fn chain(digest: [u8; 48], part: &[u8; 48]) -> [u8; 48] {
    sha384_domain_hash(b"W16/CHAIN", &[&digest, part]).0
}
const EMPTY: [u8; 48] = [0; 48];

fn open(layout: Layout, dir: &std::path::Path) -> Connection {
    let path = dir.join(format!("{layout:?}.sqlite"));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite-journal"));
    let c = Connection::open(&path).unwrap();
    c.execute_batch(
        "PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;PRAGMA cache_size=-262144;",
    )
    .unwrap();
    let columns = "point BLOB NOT NULL,amount BLOB NOT NULL,address TEXT NOT NULL,lock BLOB NOT NULL,path BLOB NOT NULL,height BLOB NOT NULL,source TEXT NOT NULL,bucket INTEGER NOT NULL";
    let schema = match layout {
        Layout::Today => format!(
            "CREATE TABLE holdings({columns},PRIMARY KEY(point)) WITHOUT ROWID;
             CREATE INDEX holdings_bucket ON holdings(bucket,point);"
        ),
        Layout::Clustered => format!(
            "CREATE TABLE holdings({columns},PRIMARY KEY(bucket,point)) WITHOUT ROWID;
             CREATE UNIQUE INDEX holdings_point ON holdings(point);"
        ),
        Layout::RowHash => format!(
            "CREATE TABLE holdings({columns},row_hash BLOB NOT NULL,PRIMARY KEY(point)) WITHOUT ROWID;
             CREATE INDEX holdings_bucket ON holdings(bucket,point,row_hash);"
        ),
        Layout::Tree => format!(
            "CREATE TABLE holdings({columns},slot INTEGER NOT NULL,row_hash BLOB NOT NULL,PRIMARY KEY(point)) WITHOUT ROWID;
             CREATE INDEX holdings_slot ON holdings(bucket,slot,point,row_hash);
             CREATE TABLE tree(bucket INTEGER NOT NULL,level INTEGER NOT NULL,idx INTEGER NOT NULL,hash BLOB NOT NULL,PRIMARY KEY(bucket,level,idx)) WITHOUT ROWID;"
        ),
        Layout::SideTable => format!(
            "CREATE TABLE holdings({columns},PRIMARY KEY(point)) WITHOUT ROWID;
             CREATE TABLE coin_rows(bucket INTEGER NOT NULL,point BLOB NOT NULL,amount BLOB NOT NULL,hash BLOB NOT NULL,PRIMARY KEY(bucket,point)) WITHOUT ROWID;"
        ),
    };
    c.execute_batch(&format!(
        "{schema}
         CREATE INDEX holdings_amount ON holdings(amount DESC,point);
         CREATE INDEX holdings_address ON holdings(address,point);
         CREATE INDEX holdings_address_amount ON holdings(address,amount DESC,point);
         CREATE TABLE buckets(bucket INTEGER PRIMARY KEY,hash BLOB NOT NULL);"
    ))
    .unwrap();
    c
}

/// Statements prepared once for the whole run: the wallet builds rusqlite without its statement cache.
struct Sql<'c> {
    c: &'c Connection,
    kept: RefCell<HashMap<&'static str, Statement<'c>>>,
}

impl<'c> Sql<'c> {
    fn new(c: &'c Connection) -> Self {
        Self {
            c,
            kept: RefCell::new(HashMap::new()),
        }
    }

    fn with<T>(&self, sql: &'static str, f: impl FnOnce(&mut Statement<'c>) -> T) -> T {
        let mut kept = self.kept.borrow_mut();
        let statement = kept
            .entry(sql)
            .or_insert_with(|| self.c.prepare(sql).unwrap());
        f(statement)
    }
}

fn insert(c: &Sql<'_>, layout: Layout, row: &Row) {
    let b = bucket(&row.point);
    match layout {
        Layout::Today | Layout::Clustered | Layout::SideTable => {
            c.with(
                "INSERT INTO holdings VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                |s| {
                    s.execute(params![
                        row.point,
                        row.amount.as_slice(),
                        row.address,
                        row.lock.as_slice(),
                        row.path.as_slice(),
                        row.height.as_slice(),
                        row.source,
                        b
                    ])
                    .unwrap()
                },
            );
            if matches!(layout, Layout::SideTable) {
                c.with("INSERT INTO coin_rows VALUES(?1,?2,?3,?4)", |s| {
                    s.execute(params![
                        b,
                        row.point,
                        row.amount.as_slice(),
                        row_hash(row).as_slice()
                    ])
                    .unwrap()
                });
            }
        }
        Layout::RowHash => {
            c.with(
                "INSERT INTO holdings VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                |s| {
                    s.execute(params![
                        row.point,
                        row.amount.as_slice(),
                        row.address,
                        row.lock.as_slice(),
                        row.path.as_slice(),
                        row.height.as_slice(),
                        row.source,
                        b,
                        row_hash(row).as_slice()
                    ])
                    .unwrap()
                },
            );
        }
        Layout::Tree => {
            c.with(
                "INSERT INTO holdings VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                |s| {
                    s.execute(params![
                        row.point,
                        row.amount.as_slice(),
                        row.address,
                        row.lock.as_slice(),
                        row.path.as_slice(),
                        row.height.as_slice(),
                        row.source,
                        b,
                        slot(&row.point),
                        row_hash(row).as_slice()
                    ])
                    .unwrap()
                },
            );
        }
    }
}

fn decode(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        point: r.get(0)?,
        amount: r.get::<_, Vec<u8>>(1)?.try_into().unwrap(),
        address: r.get(2)?,
        lock: r.get::<_, Vec<u8>>(3)?.try_into().unwrap(),
        path: r.get::<_, Vec<u8>>(4)?.try_into().unwrap(),
        height: r.get::<_, Vec<u8>>(5)?.try_into().unwrap(),
        source: r.get(6)?,
    })
}

/// The commitment of one bucket from its rows, as each layout makes it.
fn bucket_digest(c: &Sql<'_>, layout: Layout, b: u32) -> [u8; 48] {
    match layout {
        Layout::Today | Layout::Clustered => c.with(
            "SELECT point,amount,address,lock,path,height,source FROM holdings WHERE bucket=?1 ORDER BY point",
            |statement| {
                let mut rows = statement.query([b]).unwrap();
                let mut digest = EMPTY;
                while let Some(r) = rows.next().unwrap() {
                    digest = chain(digest, &decoded_hash(&decode(r).unwrap()));
                }
                digest
            },
        ),
        Layout::RowHash => c.with(
            "SELECT row_hash FROM holdings WHERE bucket=?1 ORDER BY point",
            |statement| {
                let mut rows = statement.query([b]).unwrap();
                let mut digest = EMPTY;
                while let Some(r) = rows.next().unwrap() {
                    let hash: Vec<u8> = r.get(0).unwrap();
                    digest = chain(digest, &hash.try_into().unwrap());
                }
                digest
            },
        ),
        Layout::SideTable => c.with(
            "SELECT amount,hash FROM coin_rows WHERE bucket=?1 ORDER BY point",
            |statement| {
                let mut rows = statement.query([b]).unwrap();
                let mut digest = EMPTY;
                let mut atoms = 0_u128;
                while let Some(r) = rows.next().unwrap() {
                    let amount: Vec<u8> = r.get(0).unwrap();
                    atoms += u128::from_be_bytes(amount.try_into().unwrap());
                    let hash: Vec<u8> = r.get(1).unwrap();
                    digest = chain(digest, &hash.try_into().unwrap());
                }
                std::hint::black_box(atoms);
                digest
            },
        ),
        Layout::Tree => unreachable!("a tree changes by slot"),
    }
}

fn leaf(c: &Sql<'_>, b: u32, s: u32) -> [u8; 48] {
    c.with(
        "SELECT row_hash FROM holdings WHERE bucket=?1 AND slot=?2 ORDER BY point",
        |statement| {
            let mut rows = statement.query([b, s]).unwrap();
            let mut digest = EMPTY;
            while let Some(r) = rows.next().unwrap() {
                let hash: Vec<u8> = r.get(0).unwrap();
                digest = chain(digest, &hash.try_into().unwrap());
            }
            digest
        },
    )
}
fn node(c: &Sql<'_>, b: u32, level: u32, idx: u32) -> [u8; 48] {
    c.with(
        "SELECT hash FROM tree WHERE bucket=?1 AND level=?2 AND idx=?3",
        |statement| {
            statement
                .query_row([b, level, idx], |r| r.get::<_, Vec<u8>>(0))
                .optional()
                .unwrap()
        },
    )
    .map_or(EMPTY, |hash| hash.try_into().unwrap())
}
fn put_node(c: &Sql<'_>, b: u32, level: u32, idx: u32, hash: &[u8; 48]) {
    if *hash == EMPTY {
        c.with(
            "DELETE FROM tree WHERE bucket=?1 AND level=?2 AND idx=?3",
            |statement| statement.execute([b, level, idx]).unwrap(),
        );
    } else {
        c.with(
            "INSERT OR REPLACE INTO tree VALUES(?1,?2,?3,?4)",
            |statement| {
                statement
                    .execute(params![b, level, idx, hash.as_slice()])
                    .unwrap()
            },
        );
    }
}
/// A slot's leaf, then its path up to the bucket root: one hash per level.
fn update_slot(c: &Sql<'_>, b: u32, s: u32) -> [u8; 48] {
    let mut hash = leaf(c, b, s);
    put_node(c, b, SLOT_BITS, s, &hash);
    let mut idx = s;
    for level in (0..SLOT_BITS).rev() {
        let sibling = node(c, b, level + 1, idx ^ 1);
        let (left, right) = if idx & 1 == 0 {
            (hash, sibling)
        } else {
            (sibling, hash)
        };
        hash = if left == EMPTY && right == EMPTY {
            EMPTY
        } else {
            sha384_domain_hash(b"W16/NODE", &[&left, &right]).0
        };
        idx >>= 1;
        put_node(c, b, level, idx, &hash);
    }
    hash
}

/// A bucket's whole tree from its rows, level by level.
fn build_tree(c: &Sql<'_>, b: u32) -> [u8; 48] {
    let mut level = c.with(
        "SELECT slot,row_hash FROM holdings WHERE bucket=?1 ORDER BY slot,point",
        |statement| {
            let mut rows = statement.query([b]).unwrap();
            let mut level: BTreeMap<u32, [u8; 48]> = BTreeMap::new();
            while let Some(r) = rows.next().unwrap() {
                let s: u32 = r.get(0).unwrap();
                let hash: Vec<u8> = r.get(1).unwrap();
                let digest = level.entry(s).or_insert(EMPTY);
                *digest = chain(*digest, &hash.try_into().unwrap());
            }
            level
        },
    );
    for (s, hash) in &level {
        put_node(c, b, SLOT_BITS, *s, hash);
    }
    for depth in (0..SLOT_BITS).rev() {
        let mut parents: BTreeMap<u32, [u8; 48]> = BTreeMap::new();
        for idx in level.keys().map(|idx| idx >> 1).collect::<BTreeSet<_>>() {
            let left = level.get(&(idx << 1)).copied().unwrap_or(EMPTY);
            let right = level.get(&((idx << 1) | 1)).copied().unwrap_or(EMPTY);
            let hash = sha384_domain_hash(b"W16/NODE", &[&left, &right]).0;
            put_node(c, b, depth, idx, &hash);
            parents.insert(idx, hash);
        }
        level = parents;
    }
    level.get(&0).copied().unwrap_or(EMPTY)
}

fn store_bucket(c: &Sql<'_>, b: u32, hash: &[u8; 48]) {
    c.with(
        "INSERT OR REPLACE INTO buckets VALUES(?1,?2)",
        |statement| statement.execute(params![b, hash.as_slice()]).unwrap(),
    );
}

/// Every bucket from all rows, as the check at open does; returns the rows read.
fn verify(c: &Connection, layout: Layout) -> u64 {
    let order = match layout {
        Layout::Clustered => "bucket,point",
        _ => "point",
    };
    let mut statement = c
        .prepare(&format!(
            "SELECT point,amount,address,lock,path,height,source,bucket FROM holdings ORDER BY {order}"
        ))
        .unwrap();
    let mut rows = statement.query([]).unwrap();
    let mut chains: BTreeMap<u32, [u8; 48]> = BTreeMap::new();
    let mut count = 0;
    while let Some(r) = rows.next().unwrap() {
        let row = decode(r).unwrap();
        let b: u32 = r.get(7).unwrap();
        let hash = match layout {
            Layout::Today | Layout::Clustered => decoded_hash(&row),
            Layout::RowHash | Layout::Tree | Layout::SideTable => row_hash(&row),
        };
        let digest = chains.entry(b).or_insert(EMPTY);
        *digest = chain(*digest, &hash);
        count += 1;
    }
    if matches!(layout, Layout::SideTable) {
        // The stored hashes in bucket order must give the same chains as the rows themselves.
        let mut stored = c
            .prepare("SELECT bucket,hash FROM coin_rows ORDER BY bucket,point")
            .unwrap();
        let mut rows = stored.query([]).unwrap();
        let mut again: BTreeMap<u32, [u8; 48]> = BTreeMap::new();
        while let Some(r) = rows.next().unwrap() {
            let b: u32 = r.get(0).unwrap();
            let hash: Vec<u8> = r.get(1).unwrap();
            let digest = again.entry(b).or_insert(EMPTY);
            *digest = chain(*digest, &hash.try_into().unwrap());
        }
        assert_eq!(again, chains);
    }
    count
}

fn run(layout: Layout) {
    let rows: u64 = std::env::var("TENRAI_W16_ROWS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(1_000_000);
    let dir = std::path::PathBuf::from(
        std::env::var("TENRAI_W16_DIR")
            .unwrap_or_else(|_| std::env::temp_dir().display().to_string()),
    );
    std::fs::create_dir_all(&dir).unwrap();
    let c = open(layout, &dir);
    let sql = Sql::new(&c);
    let started = Instant::now();
    let mut start = 0;
    while start < rows {
        let end = (start + 100_000).min(rows);
        c.execute_batch("BEGIN").unwrap();
        for i in start..end {
            insert(&sql, layout, &row(i));
        }
        c.execute_batch("COMMIT").unwrap();
        start = end;
    }
    // The first commitments, outside the measured rounds.
    {
        c.execute_batch("BEGIN").unwrap();
        let buckets = c
            .prepare("SELECT DISTINCT bucket FROM holdings")
            .unwrap()
            .query_map([], |r| r.get::<_, u32>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        for b in buckets {
            let hash = match layout {
                Layout::Tree => build_tree(&sql, b),
                _ => bucket_digest(&sql, layout, b),
            };
            store_bucket(&sql, b, &hash);
        }
        c.execute_batch("COMMIT").unwrap();
    }
    let loaded = started.elapsed();
    let mut next = rows;
    let mut removed = 0_u64;
    let mut times = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let round = Instant::now();
        c.execute_batch("BEGIN").unwrap();
        let mut dirty = BTreeSet::new();
        for _ in 0..ADDED {
            let new = row(next);
            next += 1;
            dirty.insert((bucket(&new.point), slot(&new.point)));
            insert(&sql, layout, &new);
        }
        for _ in 0..REMOVED {
            let old = row(removed * 7 % rows);
            removed += 1;
            let gone = sql.with("DELETE FROM holdings WHERE point=?1", |statement| {
                statement.execute([&old.point]).unwrap()
            });
            if matches!(layout, Layout::SideTable) {
                sql.with(
                    "DELETE FROM coin_rows WHERE bucket=?1 AND point=?2",
                    |statement| {
                        statement
                            .execute(params![bucket(&old.point), old.point])
                            .unwrap()
                    },
                );
            }
            if gone > 0 {
                dirty.insert((bucket(&old.point), slot(&old.point)));
            }
        }
        let mut buckets = BTreeMap::new();
        for (b, s) in dirty {
            match layout {
                Layout::Tree => {
                    buckets.insert(b, update_slot(&sql, b, s));
                }
                _ => {
                    buckets
                        .entry(b)
                        .or_insert_with(|| bucket_digest(&sql, layout, b));
                }
            }
        }
        for (b, hash) in buckets {
            store_bucket(&sql, b, &hash);
        }
        c.execute_batch("COMMIT").unwrap();
        times.push(round.elapsed().as_secs_f64() * 1000.0);
    }
    times.sort_by(f64::total_cmp);
    let checked = Instant::now();
    let read = verify(&c, layout);
    let verified = checked.elapsed();
    let bytes = std::fs::metadata(dir.join(format!("{layout:?}.sqlite")))
        .unwrap()
        .len();
    println!(
        "W16 {layout:?} rows={rows} buckets={} load_s={:.1} round_ms p50={:.1} p90={:.1} max={:.1} (adds {ADDED}, removes {REMOVED}) verify_s={:.1} verified_rows={read} bytes_per_row={:.0} file_gb={:.2}",
        1_u32 << bucket_bits(),
        loaded.as_secs_f64(),
        times[ROUNDS / 2],
        times[ROUNDS * 9 / 10],
        times[ROUNDS - 1],
        verified.as_secs_f64(),
        bytes as f64 / rows as f64,
        bytes as f64 / 1e9
    );
    drop(sql);
    drop(c);
    let _ = std::fs::remove_file(dir.join(format!("{layout:?}.sqlite")));
}

#[test]
#[ignore = "W16 study, run on purpose with TENRAI_W16_ROWS"]
fn w16_today() {
    run(Layout::Today);
}
#[test]
#[ignore = "W16 study, run on purpose with TENRAI_W16_ROWS"]
fn w16_clustered() {
    run(Layout::Clustered);
}
#[test]
#[ignore = "W16 study, run on purpose with TENRAI_W16_ROWS"]
fn w16_row_hash() {
    run(Layout::RowHash);
}
#[test]
#[ignore = "W16 study, run on purpose with TENRAI_W16_ROWS"]
fn w16_tree() {
    run(Layout::Tree);
}
#[test]
#[ignore = "W16 study, run on purpose with TENRAI_W16_ROWS"]
fn w16_side_table() {
    run(Layout::SideTable);
}
