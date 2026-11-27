use super::{State, execute};
use crate::{
    DaemonArgs,
    output::{Doc, trai},
    ready::NotSynced,
    session::Session,
    transfer::{self, Gather},
};
use anyhow::{Result, anyhow, bail};
use std::{future::Future, sync::Arc, time::Duration};
use tenrai_primitives::{params::wallet::MAX_OPEN_COMPOUND_TRANSFERS, parse_trai_amount};

const SETTLE_DELAY: Duration = Duration::from_secs(2);
const RECHECK: Duration = Duration::from_secs(60);

pub(crate) struct Auto {
    compound_above: Option<usize>,
    sweep_to: Option<String>,
    sweep_min: u128,
    fee: String,
}

impl Auto {
    #[cfg(test)]
    pub(crate) fn refund_fixture() -> Self {
        Self {
            compound_above: None,
            sweep_to: None,
            sweep_min: 0,
            fee: "normal".into(),
        }
    }

    pub(crate) fn new(arguments: &DaemonArgs) -> Result<Self> {
        if arguments.auto_compound.is_some_and(|outputs| outputs < 2) {
            bail!("--auto-compound needs at least 2 outputs");
        }
        let sweep_min = parse_trai_amount(arguments.auto_sweep_min.trim()).map_err(|_| {
            anyhow!("--auto-sweep-min must be a TRAI amount with at most 8 decimals")
        })?;
        Ok(Self {
            compound_above: arguments.auto_compound,
            sweep_to: arguments.auto_sweep_to.clone(),
            sweep_min,
            fee: arguments.auto_fee.clone(),
        })
    }

    pub(crate) const fn enabled(&self) -> bool {
        self.compound_above.is_some() || self.sweep_to.is_some()
    }

    /// A sweep to an own address would forward funds in a circle.
    pub(crate) fn check(&self, session: &Session) -> Result<()> {
        let Some(to) = &self.sweep_to else {
            return Ok(());
        };
        let address = transfer::recipient(to, session.network())?;
        if session
            .account
            .owned(&address.to_text(session.network()))
            .is_some()
        {
            bail!("--auto-sweep-to must be an address outside this wallet");
        }
        Ok(())
    }

    pub(crate) fn describe(&self) -> Doc {
        Doc::new()
            .put("compound_above_outputs", self.compound_above)
            .put("sweep_to", self.sweep_to.clone())
            .put("sweep_min", trai(self.sweep_min))
            .put("fee", self.fee.clone())
    }
}

pub(crate) async fn run(state: Arc<State>, stop: impl Future<Output = ()>) {
    tokio::pin!(stop);
    let mut last_error = None;
    loop {
        tokio::select! {
            () = &mut stop => return,
            () = state.poke.notified() => {}
            () = tokio::time::sleep(RECHECK) => {}
        }
        tokio::select! {
            () = &mut stop => return,
            () = tokio::time::sleep(SETTLE_DELAY) => {}
        }
        match pass(&state).await {
            Ok(()) => last_error = None,
            Err(error) => {
                // Log the start of catch-up once per outage.
                let text = if error.downcast_ref::<NotSynced>().is_some() {
                    "it waits until the node is synchronized".to_owned()
                } else {
                    crate::output::error_text(&error)
                };
                if last_error.as_ref() != Some(&text) {
                    tracing::warn!("automatic forwarding failed: {text}");
                    last_error = Some(text);
                }
            }
        }
    }
}

async fn pass(state: &State) -> Result<()> {
    let auto = &state.auto;
    let mut session = state.session.lock().await;
    // Serialize sweeps. Compounds can overlap on disjoint reserved inputs.
    let busy = |session: &Session, kind: &str| {
        let limit = match kind {
            "compound" => MAX_OPEN_COMPOUND_TRANSFERS,
            _ => 1,
        };
        session.waiting().filter(|sent| sent.kind == kind).count() >= limit
    };
    let (gather, kind) = match &auto.sweep_to {
        Some(to) => {
            let amount = session.available()?;
            if busy(&session, "sweep") || amount == 0 || amount < auto.sweep_min {
                return Ok(());
            }
            tracing::info!("forwarding {} TRAI to {to}", trai(amount));
            (Gather::To(to.as_str()), "sweep")
        }
        None => match auto.compound_above {
            Some(limit)
                if session
                    .account
                    .addresses()
                    .iter()
                    .any(|address| session.account.address_total(address).1 > limit as u64)
                    && !busy(&session, "compound") =>
            {
                tracing::info!("compounding addresses that hold more than {limit} outputs");
                (Gather::Compound(limit), "compound")
            }
            _ => return Ok(()),
        },
    };
    let operation = session.begin(false).await?;
    if busy(&session, kind) {
        return Ok(());
    }
    let rules = transfer::rules(&session).await?;
    let steps = transfer::sweep_steps(&session, &rules, gather, &auto.fee, None).await?;
    execute(state, &mut session, &operation, &rules, steps, false).await?;
    Ok(())
}
