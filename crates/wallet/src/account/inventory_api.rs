use super::*;

impl Account {
    pub fn ensure_complete(&self) -> Result<(), AccountError> {
        if !self.ready {
            return Err(AccountError::InventoryIncomplete);
        }
        Ok(())
    }
    pub fn total(&self) -> Result<u128, AccountError> {
        self.ensure_complete()?;
        Ok(self.totals.total())
    }
    pub fn outputs(&self) -> Result<u64, AccountError> {
        self.ensure_complete()?;
        Ok(self.totals.outputs())
    }
    /// Exact balance and output count of one tracked address.
    pub fn address_total(&self, address: &str) -> (u128, u64) {
        self.totals.get(address).copied().unwrap_or_default()
    }
    pub fn holding(&self, point: OutPoint) -> Result<Option<Holding>, AccountError> {
        self.ensure_complete()?;
        self.holdings.get(point)
    }
    pub fn holding_page(
        &self,
        after: Option<OutPoint>,
        limit: usize,
        address: Option<&str>,
    ) -> Result<HoldingPage, AccountError> {
        self.ensure_complete()?;
        let rows = self.holdings.page(after, limit, address)?;
        let next = (rows.len() == limit)
            .then(|| rows.last().map(|row| row.coin.outpoint))
            .flatten();
        Ok(HoldingPage { rows, next })
    }
    pub fn largest_holdings(
        &self,
        count: usize,
        address: Option<&str>,
        reserved: &BTreeSet<OutPoint>,
    ) -> Result<Vec<Holding>, AccountError> {
        self.ensure_complete()?;
        if count == 0 || count > 10_000 {
            return Err(AccountError::InventoryPage);
        }
        let mut rows = Vec::with_capacity(count);
        let mut after = None;
        loop {
            let page = self
                .holdings
                .largest_page(after, inventory::PAGE, address)?;
            if page.is_empty() {
                break;
            }
            for holding in page {
                after = Some((holding.coin.amount, holding.coin.outpoint));
                if reserved.contains(&holding.coin.outpoint)
                    || address.is_some_and(|address| holding.address.as_ref() != address)
                {
                    continue;
                }
                rows.push(holding);
                if rows.len() == count {
                    return Ok(rows);
                }
            }
        }
        Ok(rows)
    }
    /// As `largest_holdings` from the other end: the smallest unreserved holdings first.
    pub fn smallest_holdings(
        &self,
        count: usize,
        address: Option<&str>,
        reserved: &BTreeSet<OutPoint>,
    ) -> Result<Vec<Holding>, AccountError> {
        self.ensure_complete()?;
        if count == 0 || count > 10_000 {
            return Err(AccountError::InventoryPage);
        }
        let mut rows = Vec::with_capacity(count);
        let mut after = None;
        loop {
            let page = self
                .holdings
                .smallest_page(after, inventory::PAGE, address)?;
            if page.is_empty() {
                break;
            }
            for holding in page {
                after = Some((holding.coin.amount, holding.coin.outpoint));
                if reserved.contains(&holding.coin.outpoint)
                    || address.is_some_and(|address| holding.address.as_ref() != address)
                {
                    continue;
                }
                rows.push(holding);
                if rows.len() == count {
                    return Ok(rows);
                }
            }
        }
        Ok(rows)
    }
    pub fn largest_coins(
        &self,
        count: usize,
        reserved: &BTreeSet<OutPoint>,
    ) -> Result<Vec<Coin>, AccountError> {
        Ok(self
            .largest_holdings(count, None, reserved)?
            .into_iter()
            .map(|row| row.coin)
            .collect())
    }
    /// Selects up to 512 inputs from addresses that need consolidation, ordered by amount.
    pub fn consolidation_coins(
        &self,
        above: usize,
        reserved: &BTreeSet<OutPoint>,
        smallest_first: bool,
    ) -> Result<Vec<Coin>, AccountError> {
        self.ensure_complete()?;
        let mut rows = Vec::new();
        for address in self.addresses() {
            if self.address_total(&address).1 <= above.max(1) as u64 {
                continue;
            }
            let wanted = 512 - rows.len();
            let group = if smallest_first {
                self.smallest_holdings(wanted, Some(&address), reserved)?
            } else {
                self.largest_holdings(wanted, Some(&address), reserved)?
            };
            if group.len() > 1 {
                rows.extend(group.into_iter().map(|holding| holding.coin));
            }
            if rows.len() >= 511 {
                break;
            }
        }
        Ok(rows)
    }
    pub fn coin_source(
        &self,
        reserved: BTreeSet<OutPoint>,
    ) -> Result<AccountCoins<'_>, AccountError> {
        self.ensure_complete()?;
        if reserved.len() > 4096 {
            return Err(AccountError::TooManyReservations);
        }
        let mut available = self.total()?;
        for point in &reserved {
            if let Some(holding) = self.holdings.get(*point)? {
                available = available
                    .checked_sub(holding.coin.amount)
                    .ok_or(AccountError::Arithmetic)?;
            }
        }
        Ok(AccountCoins {
            account: self,
            reserved,
            available,
        })
    }
}

pub struct HoldingPage {
    pub rows: Vec<Holding>,
    pub next: Option<OutPoint>,
}
pub struct AccountCoins<'a> {
    account: &'a Account,
    reserved: BTreeSet<OutPoint>,
    available: u128,
}
impl crate::CoinSource for AccountCoins<'_> {
    fn indexed(&self) -> bool {
        true
    }
    fn largest(&self, limit: usize) -> Result<Vec<Coin>, crate::SpendError> {
        if limit == 0 || limit > 8 {
            return Err(crate::SpendError::CoinSource);
        }
        self.account
            .largest_coins(limit, &self.reserved)
            .map_err(|_| crate::SpendError::CoinSource)
    }
    fn available(&self) -> Result<u128, crate::SpendError> {
        self.account
            .ensure_complete()
            .map_err(|_| crate::SpendError::CoinSource)?;
        Ok(self.available)
    }
    fn visit(
        &self,
        take: &mut dyn FnMut(Coin) -> Result<bool, crate::SpendError>,
    ) -> Result<(), crate::SpendError> {
        self.account
            .ensure_complete()
            .map_err(|_| crate::SpendError::CoinSource)?;
        let mut after = None;
        loop {
            let rows = self
                .account
                .holdings
                .page(after, inventory::PAGE, None)
                .map_err(|_| crate::SpendError::CoinSource)?;
            if rows.is_empty() {
                return Ok(());
            }
            for holding in rows {
                after = Some(holding.coin.outpoint);
                if !self.reserved.contains(&holding.coin.outpoint) && !take(holding.coin)? {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
