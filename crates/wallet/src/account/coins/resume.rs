//! Resume sealed finite ranges before asking for another global address snapshot.
use super::*;
use address_outputs::ReadProgress;
impl Account {
    pub(in crate::account) async fn resume_reads(
        &mut self,
        service: &Service,
        _addresses: &[String],
    ) -> Result<(), AccountError> {
        let pending = self
            .pending_reads()
            .into_iter()
            .map(|(address, _)| address)
            .collect::<Vec<_>>();
        let mut budget = cohort::cohort_budget()?;
        for address in pending {
            let phase = self.read_progress(&address);
            let result = match phase {
                Some(ReadProgress::Tail(tail)) if tail.base.is_none() => {
                    let mut sink = AddressSink {
                        account: self,
                        address: &address,
                    };
                    address_outputs::advance_into(
                        service,
                        &address,
                        tail.after,
                        tail.target,
                        &mut sink,
                        &mut budget,
                    )
                    .await
                    .map_err(AccountError::from)
                }
                Some(_) => self
                    .read_address(service, &address, &mut budget)
                    .await
                    .map(|_| ()),
                None => Ok(()),
            };
            match result {
                Err(AccountError::AddressOutputs(AddressOutputsError::HistoryGap)) => {
                    self.reset_address(&address).await?;
                    self.read_address(service, &address, &mut budget).await?;
                }
                result => result?,
            }
        }
        Ok(())
    }
}
