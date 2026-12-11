//! Bound-key index seeks. Optional filters change the SQL shape, never add runtime OR predicates.
use super::*;
use rusqlite::types::Value;
const COLUMNS: &str = "point,amount,address,lock,path,height,source";
pub(super) struct Query {
    pub sql: String,
    pub values: Vec<Value>,
}
impl Query {
    fn from(table: &str, columns: &str, index: &str) -> Self {
        Self {
            sql: format!("SELECT {columns} FROM {table}{index}"),
            values: Vec::with_capacity(4),
        }
    }
    fn condition(&mut self, column: &str, operator: &str, value: Value) {
        self.sql.push_str(if self.values.is_empty() {
            " WHERE "
        } else {
            " AND "
        });
        self.values.push(value);
        self.sql
            .push_str(&format!("{column}{operator}?{}", self.values.len()));
    }
    fn finish(mut self, order: &str, limit: usize) -> Self {
        self.values.push(Value::Integer(limit as i64));
        self.sql
            .push_str(&format!(" ORDER BY {order} LIMIT ?{}", self.values.len()));
        self
    }
    pub fn holdings(&self, connection: &Connection) -> Result<Vec<Holding>, AccountError> {
        let mut statement = connection.prepare(&self.sql)?;
        let rows = statement.query_map(rusqlite::params_from_iter(self.values.iter()), decode)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(AccountError::from)
    }
}
fn point_query(
    after: Option<OutPoint>,
    address: Option<&str>,
    columns: &str,
    limit: usize,
) -> Query {
    let index = if address.is_some() {
        " INDEXED BY holdings_address"
    } else {
        ""
    };
    let mut query = Query::from("holdings", columns, index);
    if let Some(address) = address {
        query.condition("address", "=", Value::Text(address.to_owned()));
    }
    if let Some(after) = after {
        query.condition("point", ">", Value::Blob(key(after).to_vec()));
    }
    query.finish("point", limit)
}
pub(super) fn page(after: Option<OutPoint>, address: Option<&str>, limit: usize) -> Query {
    point_query(after, address, COLUMNS, limit)
}
#[cfg(test)]
pub(super) fn previous(after: Option<OutPoint>, address: Option<&str>) -> Query {
    point_query(after, address, "point,address", PAGE)
}
pub(super) enum AmountRange {
    All,
    Tie { amount: u128, after: OutPoint },
    Lower(u128),
    Higher(u128),
}
pub(super) fn largest(range: AmountRange, address: Option<&str>, limit: usize) -> Query {
    let index = if address.is_some() {
        " INDEXED BY holdings_address_amount"
    } else {
        " INDEXED BY holdings_amount"
    };
    let mut query = Query::from("holdings", COLUMNS, index);
    if let Some(address) = address {
        query.condition("address", "=", Value::Text(address.to_owned()));
    }
    let order = match range {
        AmountRange::All => "amount DESC,point",
        AmountRange::Tie { amount, after } => {
            query.condition("amount", "=", Value::Blob(amount.to_be_bytes().to_vec()));
            query.condition("point", ">", Value::Blob(key(after).to_vec()));
            "point"
        }
        AmountRange::Lower(amount) => {
            query.condition("amount", "<", Value::Blob(amount.to_be_bytes().to_vec()));
            "amount DESC,point"
        }
        AmountRange::Higher(amount) => {
            query.condition("amount", ">", Value::Blob(amount.to_be_bytes().to_vec()));
            "amount DESC,point"
        }
    };
    query.finish(order, limit)
}
/// The amount indexes read backwards: smallest amounts first, larger points first within one.
pub(super) fn smallest(range: AmountRange, address: Option<&str>, limit: usize) -> Query {
    let index = if address.is_some() {
        " INDEXED BY holdings_address_amount"
    } else {
        " INDEXED BY holdings_amount"
    };
    let mut query = Query::from("holdings", COLUMNS, index);
    if let Some(address) = address {
        query.condition("address", "=", Value::Text(address.to_owned()));
    }
    let order = match range {
        AmountRange::All => "amount,point DESC",
        AmountRange::Tie { amount, after } => {
            query.condition("amount", "=", Value::Blob(amount.to_be_bytes().to_vec()));
            query.condition("point", "<", Value::Blob(key(after).to_vec()));
            "point DESC"
        }
        AmountRange::Lower(amount) => {
            query.condition("amount", "<", Value::Blob(amount.to_be_bytes().to_vec()));
            "amount,point DESC"
        }
        AmountRange::Higher(amount) => {
            query.condition("amount", ">", Value::Blob(amount.to_be_bytes().to_vec()));
            "amount,point DESC"
        }
    };
    query.finish(order, limit)
}
pub(super) fn gone(after: Option<OutPoint>) -> Query {
    let mut query = Query::from("previous", "previous.point", "");
    if let Some(after) = after {
        query.condition("previous.point", ">", Value::Blob(key(after).to_vec()));
    }
    // The range cursor belongs to previous, and each membership probe uses holdings' primary key.
    query.sql.push_str(if query.values.is_empty() {
        " WHERE "
    } else {
        " AND "
    });
    query
        .sql
        .push_str("NOT EXISTS(SELECT 1 FROM holdings WHERE holdings.point=previous.point)");
    query.finish("previous.point", PAGE)
}
#[cfg(test)]
mod tests;
