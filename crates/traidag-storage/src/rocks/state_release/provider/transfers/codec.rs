use super::*;

const VERSION: u16 = 1;
const ROW_BYTES: usize = 32 + 8 + 48 + 8 + 1 + 5 * 8;
const HEADER_BYTES: usize = 2 + 48 + 1;
pub(super) const KEY: &[u8] = b"retention/provider/transfers/v1";

pub(super) fn encode(pins: &TransferPins) -> Result<Vec<u8>, StoreError> {
    let policy = pins.policy.ok_or_else(corrupt)?;
    if pins.entries.len() > MAX_TRANSFERS {
        return Err(corrupt());
    }
    let mut bytes = Vec::with_capacity(HEADER_BYTES + ROW_BYTES * pins.entries.len());
    bytes.extend_from_slice(&VERSION.to_be_bytes());
    bytes.extend_from_slice(policy.genesis.genesis_id().as_bytes());
    bytes.push(u8::try_from(pins.entries.len()).map_err(|_| corrupt())?);
    for pin in &pins.entries {
        bytes.extend_from_slice(&pin.identity);
        bytes.extend_from_slice(&pin.height.to_be_bytes());
        bytes.extend_from_slice(pin.manifest.as_bytes());
        bytes.extend_from_slice(&pin.tail_floor.to_be_bytes());
        bytes.push(u8::from(pin.tail_started));
        for number in [
            pin.issued,
            pin.expires,
            pin.height_deadline,
            pin.persisted_progress,
            pin.high_water,
        ] {
            bytes.extend_from_slice(&number.to_be_bytes());
        }
    }
    Ok(bytes)
}

pub(super) fn decode(
    bytes: &[u8],
    policy: Policy,
    unix: u64,
    now: Instant,
) -> Result<TransferPins, StoreError> {
    if bytes.len() < HEADER_BYTES
        || bytes[..2] != VERSION.to_be_bytes()
        || &bytes[2..50] != policy.genesis.genesis_id().as_bytes()
    {
        return Err(corrupt());
    }
    let count = usize::from(bytes[50]);
    if count > MAX_TRANSFERS || bytes.len() != HEADER_BYTES + count * ROW_BYTES {
        return Err(corrupt());
    }
    let mut entries = Vec::with_capacity(count);
    for row in bytes[HEADER_BYTES..].as_chunks::<ROW_BYTES>().0 {
        let mut cursor = Cursor {
            bytes: row,
            offset: 0,
        };
        let identity = cursor.fixed()?;
        let height = cursor.number()?;
        let manifest = Hash384(cursor.fixed()?);
        let tail_floor = cursor.number()?;
        let tail_started = match cursor.fixed::<1>()? {
            [0] => false,
            [1] => true,
            _ => return Err(corrupt()),
        };
        let issued = cursor.number()?;
        let expires = cursor.number()?;
        let height_deadline = cursor.number()?;
        let persisted_progress = cursor.number()?;
        let high_water = cursor.number()?;
        if cursor.offset != ROW_BYTES
            || issued.checked_add(HARD_LIMIT_SECONDS) != Some(expires)
            || height_deadline <= height
            || persisted_progress < issued
            || persisted_progress >= expires
            || tail_floor <= height
            || (!tail_started && height.checked_add(1) != Some(tail_floor))
            || entries.iter().any(|pin: &Pin| pin.identity == identity)
        {
            return Err(corrupt());
        }
        // A clock rollback or an expired durable idle deadline never renews a lease on restart.
        let last_progress = unix
            .checked_sub(persisted_progress)
            .filter(|elapsed| *elapsed < IDLE_LIMIT.as_secs())
            .and_then(|elapsed| now.checked_sub(Duration::from_secs(elapsed)));
        entries.push(Pin {
            identity,
            height,
            manifest,
            tail_floor,
            tail_started,
            issued,
            expires,
            height_deadline,
            persisted_progress,
            high_water,
            uncommitted_bytes: 0,
            last_progress,
        });
    }
    Ok(TransferPins {
        policy: Some(policy),
        entries,
    })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Cursor<'_> {
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        let end = self.offset.checked_add(N).ok_or_else(corrupt)?;
        let value = self.bytes.get(self.offset..end).ok_or_else(corrupt)?;
        self.offset = end;
        value.try_into().map_err(|_| corrupt())
    }

    fn number(&mut self) -> Result<u64, StoreError> {
        self.fixed().map(u64::from_be_bytes)
    }
}
