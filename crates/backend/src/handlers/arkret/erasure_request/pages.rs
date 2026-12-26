//! An authenticated continuation names one immutable evidence set. A newer
//! winner or a changed application invalidates the old cut before slicing.
use arkret_canonical::canonical_json_bytes;
use arkret_models_kernel::governance::erasure::{
    AccountErasureHomeSeal, ERASURE_STATUS_MAX_PAGE_BYTES, evidence_digest,
};
use arkret_wire::{Cursor, ErrorCode, ServiceOperationId};

use super::*;

const DOMAIN: &[u8] = b"coauth.erasure.evidence.cursor.v1";
const VERSION: u8 = 1;
const PREFIX: &str = "ak:cursor:";

#[derive(Debug)]
pub(super) struct Continuation {
    offset: usize,
    digest: [u8; 32],
    expires: i64,
}

fn error(reason: &'static str) -> ArkretRouteError {
    ArkretRouteError::CodedDetailed {
        status: if reason == "cursor_expired" {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_REQUEST
        },
        code: if reason == "cursor_invalid" {
            ErrorCode::INVALID_REQUEST
        } else {
            ErrorCode::STREAM_RESYNC_REQUIRED
        },
        message: "erasure evidence continuation rejected".into(),
        details: vec![("reason_code", serde_json::json!(reason))],
    }
}

fn authenticate(
    stored: &StoredApplication,
    bytes: &[u8],
) -> Result<Hmac<Sha256>, ArkretRouteError> {
    let mut mac = stored.mac(DOMAIN);
    mac.update(&canonical_json_bytes(&(
        &stored.issuer_id,
        ServiceOperationId::GateAccountErasureRequestResourceGetV1.as_str(),
        &stored.application.request_id,
        &stored.application.account_id,
        &stored.holder_jkt,
    ))?);
    mac.update(bytes);
    Ok(mac)
}

impl Continuation {
    fn issue(&self, stored: &StoredApplication) -> Result<Cursor, ArkretRouteError> {
        let mut bytes = [0u8; 81];
        bytes[0] = VERSION;
        bytes[1..9].copy_from_slice(&self.expires.to_be_bytes());
        bytes[9..17].copy_from_slice(&(self.offset as u64).to_be_bytes());
        bytes[17..49].copy_from_slice(&self.digest);
        let tag = authenticate(stored, &bytes[..49])?.finalize().into_bytes();
        bytes[49..].copy_from_slice(&tag);
        Ok(Cursor::new(format!(
            "{PREFIX}{}",
            B64::encode_string(&bytes)
        ))?)
    }

    fn decode(
        stored: &StoredApplication,
        value: &str,
        now: Timestamp,
    ) -> Result<Self, ArkretRouteError> {
        let invalid = || error("cursor_invalid");
        let value = value
            .strip_prefix(PREFIX)
            .filter(|s| s.len() == 108)
            .ok_or_else(invalid)?;
        let bytes = B64::decode_vec(value).map_err(|_| invalid())?;
        if bytes.len() != 81 || bytes[0] != VERSION {
            return Err(invalid());
        }
        let expires = i64::from_be_bytes(bytes[1..9].try_into().map_err(|_| invalid())?);
        let offset = usize::try_from(u64::from_be_bytes(
            bytes[9..17].try_into().map_err(|_| invalid())?,
        ))
        .map_err(|_| invalid())?;
        if offset == 0 || Timestamp::from_millisecond(expires).is_err() {
            return Err(invalid());
        }
        if expires <= now.as_millisecond() {
            return Err(error("cursor_expired"));
        }
        authenticate(stored, &bytes[..49])?
            .verify_slice(&bytes[49..])
            .map_err(|_| error("cursor_integrity_invalid"))?;
        Ok(Self {
            offset,
            digest: bytes[17..49].try_into().map_err(|_| invalid())?,
            expires,
        })
    }
}

pub(super) fn parse(
    stored: &StoredApplication,
    req: &Request,
    now: Timestamp,
) -> Result<Option<Continuation>, ArkretRouteError> {
    let mut query = req.queries().iter_all();
    let Some((name, values)) = query.next() else {
        return Ok(None);
    };
    if name != "cursor" || values.len() != 1 || query.next().is_some() {
        return Err(error("cursor_invalid"));
    }
    Continuation::decode(stored, &values[0], now).map(Some)
}

pub(super) fn page(
    stored: &StoredApplication,
    continuation: Option<Continuation>,
    state: ErasureState,
    seal: Option<AccountErasureHomeSeal>,
    receipts: Vec<ErasureReceipt>,
    now: Timestamp,
) -> Result<AccountErasureStatusResponseBody, ArkretRouteError> {
    let (manifest, peers) = match seal {
        Some(seal) => {
            seal.validate()?;
            (Some(seal.manifest), seal.peers)
        }
        None => (None, Vec::new()),
    };
    let mut body = AccountErasureStatusResponseBody {
        application: stored.application.clone(),
        erasure_state: state,
        affected_peer_manifest: manifest,
        total_receipt_count: receipts.len() as u64,
        receipts_digest: evidence_digest(&receipts)?,
        receipts: vec![],
        peers: vec![],
        next_cursor: None,
        has_more: false,
    };
    let header_size = canonical_json_bytes(&body)?;
    let digest: [u8; 32] = Sha256::digest(&header_size).into();
    let total = peers.len() + receipts.len();
    let mut cursor = continuation.unwrap_or(Continuation {
        offset: 0,
        digest,
        expires: stored.application.retention_expires_at.as_millisecond(),
    });
    if cursor.digest != digest || cursor.expires <= now.as_millisecond() {
        return Err(error("cursor_expired"));
    }
    let start = cursor.offset;
    if start != 0 && start >= total {
        return Err(error("cursor_invalid"));
    }

    // Both MAC and offset have fixed widths. Count the exact JCS overhead,
    // including the comma, the cursor member and the change from false to true.
    let extra = canonical_json_bytes(&("next_cursor", cursor.issue(stored)?))?.len() - 2;
    let mut size = header_size.len();
    let mut end = start;
    let mut continued_end = start;
    while end < total {
        size += if end < peers.len() {
            canonical_json_bytes(&peers[end])?.len() + usize::from(end != start)
        } else {
            canonical_json_bytes(&receipts[end - peers.len()])?.len()
                + usize::from(end != start && end != peers.len())
        };
        if size > ERASURE_STATUS_MAX_PAGE_BYTES {
            break;
        }
        end += 1;
        if size + extra <= ERASURE_STATUS_MAX_PAGE_BYTES {
            continued_end = end;
        }
    }
    if end < total {
        end = continued_end;
        if start == end {
            return Err(ArkretRouteError::Internal(
                "single evidence item exceeds response budget".into(),
            ));
        }
        cursor.offset = end;
        body.next_cursor = Some(cursor.issue(stored)?);
        body.has_more = true;
    }
    body.receipts = receipts
        .into_iter()
        .skip(start.saturating_sub(peers.len()))
        .take(end.saturating_sub(peers.len().max(start)))
        .collect();
    body.peers = peers.into_iter().skip(start).take(end - start).collect();
    body.validate_shape()?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: i64) -> Timestamp {
        Timestamp::from_millisecond(1_775_000_000_000 + ms).unwrap()
    }

    fn stored() -> StoredApplication {
        let issuer_id = arkret_wire::DidCoreId::new("ak:did_core:web:home.example").unwrap();
        StoredApplication {
            application: ErasureApplication {
                account_id: arkret_wire::AccountId::new(
                    arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                    issuer_id.clone(),
                ),
                request_id: arkret_identifiers::RequestId::new(format!(
                    "ak:request:{}",
                    uuid::Uuid::now_v7()
                ))
                .unwrap(),
                recorded_at: at(0),
                retention_expires_at: at(600_000),
                withdrawal_window_ends_at: None,
            },
            issuer_id,
            holder_jkt: "original".to_owned(),
            ticket_key: [23; 32],
        }
    }

    fn reason(err: ArkretRouteError, status: StatusCode, expected: &str) {
        let ArkretRouteError::CodedDetailed {
            status: actual,
            details,
            ..
        } = err
        else {
            panic!("unexpected cursor rejection")
        };
        assert_eq!(status, actual);
        assert_eq!(details[0].1, expected);
    }

    #[test]
    fn continuation_survives_renewal_but_not_a_new_cut_or_holder() {
        let mut original = stored();
        let first = page(&original, None, ErasureState::Accepted, None, vec![], at(1)).unwrap();
        assert!(!first.has_more);
        assert!(first.next_cursor.is_none());
        let cursor = Continuation {
            offset: 1,
            expires: at(600_000).as_millisecond(),
            digest: Sha256::digest(canonical_json_bytes(&first).unwrap()).into(),
        }
        .issue(&original)
        .unwrap();
        let renewed = Continuation::decode(&original, cursor.as_str(), at(300_001)).unwrap();
        reason(
            page(
                &original,
                Some(renewed),
                ErasureState::ErasurePending,
                None,
                vec![],
                at(300_002),
            )
            .unwrap_err(),
            StatusCode::CONFLICT,
            "cursor_expired",
        );
        reason(
            Continuation::decode(&original, "ak:cursor:short", at(0)).unwrap_err(),
            StatusCode::BAD_REQUEST,
            "cursor_invalid",
        );
        original.holder_jkt = "other".to_owned();
        reason(
            Continuation::decode(&original, cursor.as_str(), at(300_002)).unwrap_err(),
            StatusCode::BAD_REQUEST,
            "cursor_integrity_invalid",
        );
        reason(
            Continuation::decode(&original, cursor.as_str(), at(600_000)).unwrap_err(),
            StatusCode::CONFLICT,
            "cursor_expired",
        );
    }
}
