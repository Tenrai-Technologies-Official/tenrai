use super::*;
use crate::{AddressBranch, Coin, DerivationPath};
use rusqlite::types::Type;
use std::sync::Arc;
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES, SpendLock};
pub(super) fn key(point: OutPoint) -> [u8; 52] {
    let mut bytes = [0; 52];
    bytes[..48].copy_from_slice(point.transaction_id.as_bytes());
    bytes[48..].copy_from_slice(&point.output_index.to_be_bytes());
    bytes
}
fn bad(column: usize) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column,
        Type::Blob,
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid public coin cache row",
        )
        .into(),
    )
}
pub(super) fn point(bytes: &[u8]) -> rusqlite::Result<OutPoint> {
    if bytes.len() != 52 {
        return Err(bad(0));
    }
    Ok(OutPoint {
        transaction_id: Hash384(bytes[..48].try_into().map_err(|_| bad(0))?),
        output_index: u32::from_be_bytes(bytes[48..].try_into().map_err(|_| bad(0))?),
    })
}
pub(super) fn decode(row: &rusqlite::Row<'_>) -> rusqlite::Result<Holding> {
    let raw_point = row.get_ref(0)?.as_blob().map_err(|_| bad(0))?;
    let amount = row.get_ref(1)?.as_blob().map_err(|_| bad(1))?;
    let address = row.get_ref(2)?.as_str().map_err(|_| bad(2))?;
    let lock = row.get_ref(3)?.as_blob().map_err(|_| bad(3))?;
    let path = row.get_ref(4)?.as_blob().map_err(|_| bad(4))?;
    let height = row.get_ref(5)?.as_blob().map_err(|_| bad(5))?;
    let source = row.get_ref(6)?.as_str().map_err(|_| bad(6))?;
    if raw_point.len() != 52
        || amount.len() != 16
        || address.is_empty()
        || address.len() > 128
        || lock.len() != SPEND_LOCK_BYTES
        || path.len() != 9
        || height.len() != 8
        || source.is_empty()
        || source.len() > 64
    {
        return Err(bad(1));
    }
    let amount = u128::from_be_bytes(amount.try_into().map_err(|_| bad(1))?);
    if amount == 0 {
        return Err(bad(1));
    }
    let lock = SpendLock::from_bytes(lock.try_into().map_err(|_| bad(3))?).map_err(|_| bad(3))?;
    let branch = match path[4] {
        0 => AddressBranch::Receive,
        1 => AddressBranch::Change,
        _ => return Err(bad(4)),
    };
    let path = DerivationPath::new(
        u32::from_be_bytes(path[..4].try_into().map_err(|_| bad(4))?),
        branch,
        u32::from_be_bytes(path[5..].try_into().map_err(|_| bad(4))?),
    )
    .map_err(|_| bad(4))?;
    Ok(Holding {
        coin: Coin {
            outpoint: point(raw_point)?,
            amount,
            lock,
            path,
        },
        address: Arc::from(address),
        source: serde_json::from_str(source).map_err(|_| bad(6))?,
        created_height: u64::from_be_bytes(height.try_into().map_err(|_| bad(5))?),
    })
}

#[cfg(test)]
mod bounded_tests {
    use super::*;
    #[test]
    fn oversized_fields_fail_while_their_sqlite_values_are_still_borrowed() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let lock = SpendLock::key_mldsa65([9; 40]).unwrap();
        let mut path = [0; 9];
        path[5..].copy_from_slice(&1u32.to_be_bytes());
        let good = vec![
            rusqlite::types::Value::Blob([1; 52].to_vec()),
            rusqlite::types::Value::Blob(1u128.to_be_bytes().to_vec()),
            rusqlite::types::Value::Text("address".to_owned()),
            rusqlite::types::Value::Blob(lock.as_bytes().to_vec()),
            rusqlite::types::Value::Blob(path.to_vec()),
            rusqlite::types::Value::Blob(1u64.to_be_bytes().to_vec()),
            rusqlite::types::Value::Text("\"regular\"".to_owned()),
        ];
        let sql = "SELECT ?1,?2,?3,?4,?5,?6,?7";
        assert!(
            db.query_row(sql, rusqlite::params_from_iter(good.iter()), decode)
                .is_ok()
        );
        for column in 0..7 {
            let mut bad = good.clone();
            bad[column] = if column == 2 || column == 6 {
                rusqlite::types::Value::Text("x".repeat(1024 * 1024))
            } else {
                rusqlite::types::Value::Blob(vec![0; 1024 * 1024])
            };
            assert!(
                db.query_row(sql, rusqlite::params_from_iter(bad.iter()), decode)
                    .is_err(),
                "column {column}"
            );
        }
        let mut wrong = good;
        wrong[0] = rusqlite::types::Value::Text("not a point".to_owned());
        assert!(
            db.query_row(sql, rusqlite::params_from_iter(wrong.iter()), decode)
                .is_err()
        );
    }
}
