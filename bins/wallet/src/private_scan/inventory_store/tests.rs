use super::*;
use std::time::{SystemTime, UNIX_EPOCH};
fn root() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "tenrai-private-inventory-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&path).unwrap();
    path
}
fn clean(path: std::path::PathBuf) {
    let canonical = fs::canonicalize(&path).unwrap();
    let temp = fs::canonicalize(std::env::temp_dir()).unwrap();
    assert!(canonical.starts_with(&temp) && canonical != temp);
    assert!(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("tenrai-private-inventory-test-")
    );
    fs::remove_dir_all(canonical).unwrap();
}
#[test]
fn immutable_objects_gc_restart_and_physical_reclamation() {
    let root = root();
    let path = root.join("account.inventory.local");
    let token = Hash384([4; 48]);
    let mut store = InventoryStore::open(&path).unwrap();
    let mut retained = None;
    for index in 0_u64..600 {
        let mut bytes = vec![9; 16_000];
        bytes[..8].copy_from_slice(&index.to_be_bytes());
        let id = tsp2_inventory_page_id(&bytes).unwrap();
        store.write(id, &bytes).unwrap();
        if index == 0 {
            retained = Some((id, bytes));
        }
    }
    assert_eq!(store.usage().unwrap(), (600, 9_600_000));
    let (id, bytes) = retained.unwrap();
    let roots = [(1, Hash384([5; 48]), id)];
    store.begin_gc(token, &roots).unwrap();
    assert!(store.write(id, &bytes).is_err());
    assert!(
        store.sweep_gc(token).is_err(),
        "unvisited roots block deletion"
    );
    store.mark_gc(1, Hash384([5; 48]), id, &[]).unwrap();
    assert!(!store.sweep_gc(token).unwrap());
    drop(store);
    let mut store = InventoryStore::open(&path).unwrap();
    assert!(store.gc_active().unwrap());
    assert!(
        store.begin_gc(token, &[]).is_err(),
        "a checkpoint token cannot silently change its roots"
    );
    store.begin_gc(token, &roots).unwrap();
    let mut rounds = 0;
    while !store.sweep_gc(token).unwrap() {
        rounds += 1;
        assert!(rounds < 10_000);
    }
    assert_eq!(store.read(id).unwrap(), bytes);
    assert_eq!(store.usage().unwrap(), (1, 16_000));
    assert!(!store.gc_active().unwrap());
    let free: i64 = store
        .connection
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        free, 0,
        "collection completion includes bounded physical reclamation"
    );
    store.begin_gc(Hash384([6; 48]), &[]).unwrap();
    while !store.sweep_gc(Hash384([6; 48])).unwrap() {}
    assert_eq!(store.usage().unwrap(), (0, 0));
    drop(store);
    clean(root);
}
#[test]
fn immutable_duplicate_write_and_corruption_are_not_acknowledged() {
    let root = root();
    let path = root.join("account.inventory.local");
    let mut store = InventoryStore::open(&path).unwrap();
    let bytes = [2; 100];
    let id = tsp2_inventory_page_id(&bytes).unwrap();
    store.write(id, &bytes).unwrap();
    store.write(id, &bytes).unwrap();
    assert_eq!(store.usage().unwrap(), (1, 100));
    assert!(store.write(id, &[3; 100]).is_err());
    store
        .connection
        .execute(
            "UPDATE inventory_objects SET body=?1 WHERE id=?2",
            params![&[7_u8; 100].as_slice(), id.as_bytes().as_slice()],
        )
        .unwrap();
    assert!(store.read(id).is_err());
    drop(store);
    clean(root);
}
