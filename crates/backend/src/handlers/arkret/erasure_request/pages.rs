//! An authenticated continuation names one immutable evidence set. A newer
//! winner or a changed application invalidates the old cut before slicing.
use arkret_canonical::canonical_json_bytes;
use arkret_models_kernel::governance::erasure::{
    AccountErasureEvidence, AccountErasureHomeSeal, ERASURE_STATUS_MAX_PAGE_BYTES,
};
use arkret_server::cursor::{Cursor as ServerCursor, CursorPurpose};
use arkret_wire::{Cursor, ErrorCode, ServiceOperationId, WireError};
use coauth_data::erasure_request::ErasurePageHandle;

use super::*;

mod propagation;

const DOMAIN: &[u8] = b"coauth.erasure.evidence.cursor.v1";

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

fn binding(
    stored: &StoredApplication,
    page: &ErasurePageHandle,
) -> Result<Hmac<Sha256>, ArkretRouteError> {
    let mut mac = stored.mac(DOMAIN);
    mac.update(&canonical_json_bytes(&(
        &stored.issuer_id,
        ServiceOperationId::GateAccountErasureRequestResourceGetV1.as_str(),
        &stored.application.request_id,
        &stored.application.account_id,
        &stored.holder_jkt,
        &page.handle,
        page.issued_at.as_millisecond(),
        page.expires_at.as_millisecond(),
        page.item_offset,
        &page.snapshot_digest,
    ))?);
    Ok(mac)
}

fn decode(value: &str, now: Timestamp) -> Result<ServerCursor, ArkretRouteError> {
    ServerCursor::decode_for_purpose_at(value, now.as_millisecond(), &CursorPurpose::Stream)
        .map_err(|err| match err {
            WireError::ProtocolCode {
                code: ErrorCode::StreamResyncRequired,
                ..
            } => error("cursor_expired"),
            _ => error("cursor_invalid"),
        })
}

pub(super) fn parse(
    req: &Request,
    now: Timestamp,
) -> Result<Option<ServerCursor>, ArkretRouteError> {
    let mut query = req.queries().iter_all();
    let Some((name, values)) = query.next() else {
        return Ok(None);
    };
    if name != "cursor" || values.len() != 1 || query.next().is_some() {
        return Err(error("cursor_invalid"));
    }
    decode(&values[0], now).map(Some)
}

pub(super) fn resolve(
    stored: &StoredApplication,
    cursor: &ServerCursor,
    row: Option<ErasurePageHandle>,
) -> Result<Continuation, ArkretRouteError> {
    let invalid = || error("cursor_integrity_invalid");
    let row = row.ok_or_else(invalid)?;
    if row.handle != cursor.h
        || row.request_id != stored.application.request_id.as_str()
        || row.issued_at != cursor.issued_at
        || row.expires_at != cursor.expires_at
        || row.expires_at > stored.application.retention_expires_at
        || row.item_offset <= 0
    {
        return Err(invalid());
    }
    binding(stored, &row)?
        .verify_slice(&row.binding_digest)
        .map_err(|_| invalid())?;
    Ok(Continuation {
        expires: row.expires_at.as_millisecond(),
        digest: row.snapshot_digest.try_into().map_err(|_| invalid())?,
        offset: usize::try_from(row.item_offset).map_err(|_| invalid())?,
    })
}

fn bind(
    stored: &StoredApplication,
    wire: ServerCursor,
    digest: [u8; 32],
    offset: usize,
) -> Result<ErasurePageHandle, ArkretRouteError> {
    let mut page = ErasurePageHandle {
        handle: wire.h,
        request_id: stored.application.request_id.to_string(),
        binding_digest: Vec::new(),
        snapshot_digest: digest.to_vec(),
        item_offset: i64::try_from(offset)
            .map_err(|_| ArkretRouteError::Internal("evidence offset overflow".into()))?,
        issued_at: wire.issued_at,
        expires_at: wire.expires_at,
    };
    page.binding_digest = binding(stored, &page)?.finalize().into_bytes().to_vec();
    Ok(page)
}

pub(super) fn page(
    stored: &StoredApplication,
    continuation: Option<Continuation>,
    state: ErasureState,
    seal: Option<AccountErasureHomeSeal>,
    receipts: Vec<ErasureReceipt>,
    now: Timestamp,
    config: &ArkretConfig,
) -> Result<(AccountErasureStatusResponseBody, Option<ErasurePageHandle>), ArkretRouteError> {
    let mut evidence = AccountErasureEvidence::from_winners(
        stored.application.clone(),
        state,
        seal,
        receipts,
        &stored.issuer_id,
    )?;
    if let Some(progress) =
        propagation::evaluate(&evidence, now, config.erasure_propagation_window_ms)
    {
        tracing::info!(
            propagation_state = progress.state(),
            pending_manifests = progress.manifests.len(),
            missing_boundaries = progress.boundaries.len(),
            timed_out = progress.timed_out(),
            physical_completion = progress.completed,
            "account erasure feedback projection"
        );
        if progress.completed {
            evidence.erasure_state = ErasureState::Completed;
            // The same independent coverage check used by offline readers
            // must authorize a Completed cut before it can be paginated.
            evidence.validate_coverage(&stored.issuer_id)?;
        }
    }
    let peers = evidence.peers;
    let receipts = evidence.receipts;
    let mut body = AccountErasureStatusResponseBody {
        application: evidence.application,
        erasure_state: evidence.erasure_state,
        affected_peer_manifest: evidence.affected_peer_manifest,
        total_receipt_count: evidence.total_receipt_count,
        receipts_digest: evidence.receipts_digest,
        receipts: vec![],
        peers: vec![],
        next_cursor: None,
        has_more: false,
    };
    let header_size = canonical_json_bytes(&body)?;
    let digest: [u8; 32] = Sha256::digest(&header_size).into();
    let total = peers.len() + receipts.len();
    let cursor = continuation.unwrap_or(Continuation {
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

    // Budget the exact encoded wire. Only the random handle and public
    // times leave this service. A continuation cannot extend the cut.
    let ttl = (cursor.expires - now.as_millisecond()).min(ServerCursor::STREAM_TTL_MAX_MS);
    let wire = ServerCursor::new_at(now, ttl)?;
    let token = Cursor::new(wire.encode()?)?;
    let extra = canonical_json_bytes(&("next_cursor", &token))?.len() - 2;
    let mut next = None;
    let mut size = header_size.len();
    let mut end = start;
    let mut continued_end = start;
    let max_items = config.erasure_status_page_limit();
    while end < total && end - start < max_items {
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
        next = Some(bind(stored, wire, digest, end)?);
        body.next_cursor = Some(token);
        body.has_more = true;
    }
    body.receipts = receipts
        .into_iter()
        .skip(start.saturating_sub(peers.len()))
        .take(end.saturating_sub(peers.len().max(start)))
        .collect();
    body.peers = peers.into_iter().skip(start).take(end - start).collect();
    body.validate_shape()?;
    Ok((body, next))
}

#[cfg(test)]
mod tests {
    use rand_core::SeedableRng;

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
        let (first, next) = page(
            &original,
            None,
            ErasureState::Accepted,
            None,
            vec![],
            at(1),
            &ArkretConfig::default(),
        )
        .unwrap();
        assert!(!first.has_more && first.next_cursor.is_none() && next.is_none());
        let wire = ServerCursor::new_at(at(1), 599_999).unwrap();
        let token = wire.encode().unwrap();
        let row = bind(
            &original,
            wire,
            Sha256::digest(canonical_json_bytes(&first).unwrap()).into(),
            1,
        )
        .unwrap();
        let cursor = decode(&token, at(300_001)).unwrap();
        let renewed = resolve(&original, &cursor, Some(row.clone())).unwrap();
        reason(
            page(
                &original,
                Some(renewed),
                ErasureState::ErasurePending,
                None,
                vec![],
                at(300_002),
                &ArkretConfig::default(),
            )
            .unwrap_err(),
            StatusCode::CONFLICT,
            "cursor_expired",
        );
        reason(
            decode("ak:cursor:short", at(0)).unwrap_err(),
            StatusCode::BAD_REQUEST,
            "cursor_invalid",
        );
        let barrier = ServerCursor::new_at(at(1), 100)
            .unwrap()
            .with_barrier()
            .encode()
            .unwrap();
        reason(
            decode(&barrier, at(600_000)).unwrap_err(),
            StatusCode::BAD_REQUEST,
            "cursor_invalid",
        );
        reason(
            resolve(&original, &cursor, None).unwrap_err(),
            StatusCode::BAD_REQUEST,
            "cursor_integrity_invalid",
        );
        let mut changed = cursor.clone();
        changed.issued_at = at(2);
        reason(
            resolve(&original, &changed, Some(row.clone())).unwrap_err(),
            StatusCode::BAD_REQUEST,
            "cursor_integrity_invalid",
        );
        let mut moved = row.clone();
        moved.item_offset += 1;
        reason(
            resolve(&original, &cursor, Some(moved)).unwrap_err(),
            StatusCode::BAD_REQUEST,
            "cursor_integrity_invalid",
        );
        original.holder_jkt = "other".to_owned();
        reason(
            resolve(&original, &cursor, Some(row)).unwrap_err(),
            StatusCode::BAD_REQUEST,
            "cursor_integrity_invalid",
        );
        reason(
            decode(&token, at(600_000)).unwrap_err(),
            StatusCode::CONFLICT,
            "cursor_expired",
        );
    }
    fn home_seal(stored: &StoredApplication, count: usize) -> AccountErasureHomeSeal {
        use arkret_models_kernel::governance::erasure::{
            AccountErasureAffectedPeerEntry, AccountErasureAffectedPeerManifest as Manifest,
            AccountErasureAffectedPeerManifestProof, evidence_digest,
        };
        use ed25519_dalek::{Signer, SigningKey};
        let peers = (0..count)
            .map(|i| AccountErasureAffectedPeerEntry {
                service_id: arkret_wire::DidCoreId::new(format!(
                    "ak:did_core:web:peer{i:05}.example"
                ))
                .unwrap(),
                mandatory_storage_boundaries: vec![],
            })
            .collect::<Vec<_>>();
        let digest =
            arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&"record").unwrap()).unwrap();
        let mut manifest = Manifest {
            schema: Manifest::SCHEMA.into(),
            account_status_record_id: arkret_wire::AccountStatusRecordId::from_record_digest(
                [5; 32],
            ),
            record_digest: digest.clone(),
            account_authority_id: stored.issuer_id.clone(),
            account_id: stored.application.account_id.clone(),
            status_sequence: 2,
            total_peer_count: peers.len() as u64,
            peers_digest: evidence_digest(&peers).unwrap(),
            issued_at: at(1),
            proof: AccountErasureAffectedPeerManifestProof {
                payload_digest: digest,
                verification_method: arkret_wire::DidUrl::new("did:web:home.example#issuer")
                    .unwrap(),
                created_at: at(1),
                signature: String::new(),
            },
        };
        manifest.proof.payload_digest = manifest.payload_digest().unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        manifest.proof.signature = B64::encode_string(
            &key.sign(&manifest.canonical_proof_input().unwrap())
                .to_bytes(),
        );
        AccountErasureHomeSeal { peers, manifest }
    }

    #[test]
    fn page_chain_keeps_frozen_manifest_across_recovery_and_invalidates_old_digest() {
        let stored = stored();
        let limit = ArkretConfig::default().erasure_status_page_limit();
        let seal = home_seal(&stored, limit + 1);
        let read = |owner, cursor, now| {
            page(
                owner,
                cursor,
                ErasureState::ErasurePending,
                Some(seal.clone()),
                vec![],
                now,
                &ArkretConfig::default(),
            )
            .unwrap()
        };
        let (first, handle) = read(&stored, None, at(2));
        assert_eq!(first.peers.len(), limit);
        let token = first.next_cursor.as_ref().unwrap();
        let bytes = canonical_json_bytes(&stored).unwrap();
        let recovered = StoredApplication::load(&bytes, &stored.holder_jkt, at(300_003)).unwrap();
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(7);
        let grant = StoredApplication::load(&bytes, &stored.holder_jkt, at(300_003))
            .unwrap()
            .issue(at(300_003), &mut rng)
            .unwrap();
        recovered
            .check(&grant.read_grant.erasure_status_token, at(300_004))
            .unwrap();
        let resume = || {
            resolve(
                &recovered,
                &decode(token.as_str(), at(300_004)).unwrap(),
                handle.clone(),
            )
            .unwrap()
        };
        let (last, tail) = read(&recovered, Some(resume()), at(300_004));
        assert!(tail.is_none());
        assert_eq!(last.peers.len(), 1);
        assert!(!last.has_more);
        reason(
            page(
                &recovered,
                Some(resume()),
                ErasureState::ErasurePending,
                None,
                vec![],
                at(300_004),
                &ArkretConfig::default(),
            )
            .unwrap_err(),
            StatusCode::CONFLICT,
            "cursor_expired",
        );
        assert_eq!(
            AccountErasureStatusResponseBody::assemble(vec![first, last])
                .unwrap()
                .peers,
            seal.peers
        );
    }

    fn local_receipt(stored: &StoredApplication, seal: &AccountErasureHomeSeal) -> ErasureReceipt {
        use ErasureAttemptOutcome::Completed;
        use ErasureStorageBoundary::AccountPrivateStore;
        use arkret_models_kernel::events_payloads::event_wire::ErasureTrigger;
        use arkret_models_kernel::governance::erasure::{
            ErasureReceiptProof, ErasureScope, ErasureSubject, ErasureSubjectKind,
        };

        ErasureReceipt {
            schema: ErasureReceipt::SCHEMA.into(),
            receipt_id: "ak:receipt:0196419b-0000-7000-8000-000000000001".into(),
            trigger: ErasureTrigger::AccountStatusRecord {
                account_status_record_id: seal.manifest.account_status_record_id.clone(),
            },
            issuer_id: stored.issuer_id.clone(),
            subject: ErasureSubject {
                kind: ErasureSubjectKind::Principal,
                subject_ref: stored.application.account_id.principal_id.to_string(),
            },
            applicable_storage_boundaries: vec![AccountPrivateStore],
            supersedes_receipt_id: None,
            scope: Some(ErasureScope {
                storage_boundary: AccountPrivateStore,
                realm_id: None,
                target_refs: None,
                retention_policy_id: None,
                service_scope: None,
            }),
            outcome: Completed,
            erased_classes: Some(vec![]),
            verification_linkage: None,
            legal_hold_ref: None,
            completed_at: at(2),
            issued_at: None,
            proofs: vec![ErasureReceiptProof {
                verification_method: arkret_wire::DidUrl::new("did:web:home.example#issuer")
                    .unwrap(),
                signature: "projection-only".into(),
            }],
        }
    }

    #[test]
    fn configured_page_limit_counts_peers_and_receipts_together() {
        let stored = stored();
        let seal = home_seal(&stored, 1);
        let local = local_receipt(&stored, &seal);
        let read = |cursor, items| {
            page(
                &stored,
                cursor,
                ErasureState::ErasurePending,
                Some(seal.clone()),
                vec![local.clone()],
                at(3),
                &ArkretConfig {
                    erasure_status_page_items: std::num::NonZeroUsize::new(items),
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let (full, none) = read(None, 2);
        assert!(none.is_none() && !full.has_more);
        let (first, handle) = read(None, 1);
        assert_eq!(first.peers, seal.peers);
        assert!(first.has_more && first.receipts.is_empty());
        let cursor = decode(first.next_cursor.as_ref().unwrap().as_str(), at(3)).unwrap();
        let (tail, none) = read(Some(resolve(&stored, &cursor, handle).unwrap()), 1);
        assert!(none.is_none() && !tail.has_more && tail.peers.is_empty());
        assert_eq!(tail.receipts, [local]);
        assert_eq!(
            AccountErasureStatusResponseBody::assemble(vec![first, tail]).unwrap(),
            AccountErasureStatusResponseBody::assemble(vec![full]).unwrap()
        );
    }

    #[test]
    fn byte_limit_splits_before_the_empty_peer_proof_and_survives_ticket_renewal() {
        use ed25519_dalek::{Signer, SigningKey};

        let stored = stored();
        let seal = home_seal(&stored, 1);
        let account = &stored.issuer_id;
        let mut local = local_receipt(&stored, &seal);
        local
            .applicable_storage_boundaries
            .push(ErasureStorageBoundary::BlobStore);
        let mut blob = local.clone();
        blob.receipt_id = "ak:receipt:0196419b-0000-7000-8000-000000000002".into();
        blob.scope.as_mut().unwrap().storage_boundary = ErasureStorageBoundary::BlobStore;
        let mut empty = local.clone();
        empty.issuer_id = seal.peers[0].service_id.clone();
        empty.proofs[0].verification_method =
            arkret_wire::DidUrl::new("did:web:peer00000.example#issuer").unwrap();
        empty.outcome = ErasureAttemptOutcome::NoApplicableBoundaries;
        empty.applicable_storage_boundaries.clear();
        empty.scope = None;
        empty.erased_classes = None;
        let receipts = |padding: usize| {
            let mut rows = vec![local.clone(), blob.clone(), empty.clone()];
            for (row, n) in rows[..2]
                .iter_mut()
                .zip([padding / 2, padding - padding / 2])
            {
                row.scope.as_mut().unwrap().service_scope = Some("x".repeat(n));
            }
            for row in &mut rows {
                let key = SigningKey::from_bytes(if &row.issuer_id == account {
                    &[7; 32]
                } else {
                    &[8; 32]
                });
                let proof = key.sign(&row.canonical_proof_input().unwrap());
                row.proofs[0].signature = B64::encode_string(&proof.to_bytes());
            }
            verified_receipt_winners(rows, account, account).unwrap()
        };
        let read = |owner, continuation, rows, now| {
            page(
                owner,
                continuation,
                ErasureState::ErasurePending,
                Some(seal.clone()),
                rows,
                now,
                &ArkretConfig::default(),
            )
            .unwrap()
        };

        // Both signed scopes grow one canonical byte per ASCII character.
        // The digest and Ed25519 signature widths do not change.
        let (sample, _) = read(&stored, None, receipts(2), at(3));
        let fit = 2 + ERASURE_STATUS_MAX_PAGE_BYTES - canonical_json_bytes(&sample).unwrap().len();
        let (exact, none) = read(&stored, None, receipts(fit), at(3));
        assert_eq!(
            canonical_json_bytes(&exact).unwrap().len(),
            ERASURE_STATUS_MAX_PAGE_BYTES
        );
        assert!(none.is_none() && !exact.has_more && exact.next_cursor.is_none());
        assert_eq!(exact.receipts.len(), 3);
        drop(exact);

        let winners = receipts(fit + 1);
        let (first, handle) = read(&stored, None, winners.clone(), at(3));
        assert!(first.has_more);
        assert_eq!(first.peers, seal.peers);
        assert_eq!(first.receipts, winners[..2]);
        assert!(canonical_json_bytes(&first).unwrap().len() <= ERASURE_STATUS_MAX_PAGE_BYTES);
        let bytes = canonical_json_bytes(&stored).unwrap();
        let recovered = StoredApplication::load(&bytes, &stored.holder_jkt, at(300_003)).unwrap();
        let mut rng = rand_chacha::ChaChaRng::seed_from_u64(27);
        let refreshed = StoredApplication::load(&bytes, &stored.holder_jkt, at(300_003))
            .unwrap()
            .issue(at(300_003), &mut rng)
            .unwrap();
        recovered
            .check(&refreshed.read_grant.erasure_status_token, at(300_004))
            .unwrap();
        let wire = decode(first.next_cursor.as_ref().unwrap().as_str(), at(300_004)).unwrap();
        let cursor = resolve(&recovered, &wire, handle).unwrap();
        let (last, tail) = read(&recovered, Some(cursor), winners.clone(), at(300_004));
        assert!(tail.is_none() && !last.has_more && last.peers.is_empty());
        assert_eq!(last.receipts, winners[2..]);
        assert_eq!(
            last.receipts[0].outcome,
            ErasureAttemptOutcome::NoApplicableBoundaries
        );
        let joined = AccountErasureStatusResponseBody::assemble(vec![first, last]).unwrap();
        joined.validate_coverage(account).unwrap();
        assert_eq!(joined.receipts, winners);
    }

    #[test]
    fn every_home_boundary_must_be_accounted_for_before_paging_completed_status() {
        use ErasureStorageBoundary::*;
        use arkret_models_kernel::governance::erasure::account_erasure_receipt_id;
        use ed25519_dalek::{Signer, SigningKey};

        let stored = stored();
        let home = &stored.issuer_id;
        let seal = home_seal(&stored, 0);
        let manifest = [
            AccountPrivateStore,
            BlobStore,
            CanonicalLogMinimization,
            DeviceSecretStore,
            MediaDerivatives,
            ProjectionStore,
            PushRoutes,
            SearchIndex,
            ServiceDefined,
        ];
        let key = SigningKey::from_bytes(&[7; 32]);
        let rows = manifest.map(|boundary| {
            let mut row = local_receipt(&stored, &seal);
            row.receipt_id =
                account_erasure_receipt_id(home, &seal.manifest.account_status_record_id, boundary);
            row.applicable_storage_boundaries = manifest.to_vec();
            row.scope.as_mut().unwrap().storage_boundary = boundary;
            let proof = key.sign(&row.canonical_proof_input().unwrap());
            row.proofs[0].signature = B64::encode_string(&proof.to_bytes());
            row
        });
        let read = |cursor, receipts| {
            page(
                &stored,
                cursor,
                ErasureState::ErasurePending,
                Some(seal.clone()),
                verified_receipt_winners(receipts, home, home).unwrap(),
                at(3),
                &ArkretConfig {
                    erasure_status_page_items: std::num::NonZeroUsize::new(2),
                    ..Default::default()
                },
            )
        };
        // The first page can be identical while an unseen slot changes.
        // Replaying the private receipt cannot fill any of those slots.
        for missing in 0..rows.len() {
            let mut partial = rows.to_vec();
            partial.remove(missing);
            partial.push(partial[0].clone());
            let (first, handle) = read(None, partial).unwrap();
            assert_eq!(first.erasure_state, ErasureState::ErasurePending);
            assert_eq!(first.total_receipt_count, 8);
            let token = decode(first.next_cursor.as_ref().unwrap().as_str(), at(3)).unwrap();
            let cursor = resolve(&stored, &token, handle).unwrap();
            reason(
                read(Some(cursor), rows.to_vec()).err().unwrap(),
                StatusCode::CONFLICT,
                "cursor_expired",
            );
        }

        let mut pages = Vec::new();
        let mut cursor = None;
        for _ in 0..5 {
            let (body, handle) = read(cursor.take(), rows.iter().rev().cloned().collect()).unwrap();
            assert_eq!(body.erasure_state, ErasureState::Completed);
            assert_eq!(body.total_receipt_count, 9);
            if let Some(token) = &body.next_cursor {
                let token = decode(token.as_str(), at(3)).unwrap();
                cursor = Some(resolve(&stored, &token, handle).unwrap());
            }
            pages.push(body);
        }
        assert!(cursor.is_none());
        let joined = AccountErasureStatusResponseBody::assemble(pages).unwrap();
        assert_eq!(joined.receipts, rows);
        let coverage = joined.validate_coverage(home).unwrap();
        assert!(coverage.feedback_complete && coverage.erasure_complete);
    }

    #[test]
    fn erasure_deadline_and_late_winners_govern_the_full_holder_cut() {
        use ErasureAttemptOutcome::{
            BlockedByLegalHold, Completed, NoApplicableBoundaries, PartiallyCompleted,
        };
        use ErasureStorageBoundary::{BlobStore, SearchIndex};
        let stored = stored();
        let seal = home_seal(&stored, 2);
        let peer = &seal.peers[0].service_id;
        let empty_peer = &seal.peers[1].service_id;
        let home = &stored.issuer_id;
        let cut = |receipts| {
            let winners = verified_receipt_winners(receipts, home, home).unwrap();
            AccountErasureEvidence::from_winners(
                stored.application.clone(),
                ErasureState::ErasurePending,
                Some(seal.clone()),
                winners,
                home,
            )
            .unwrap()
        };
        let id = |n: u8| format!("ak:receipt:0196419b-0000-7000-8000-{n:012}");
        let local = local_receipt(&stored, &seal);
        let mut blob = local.clone();
        blob.issuer_id = peer.clone();
        blob.applicable_storage_boundaries = vec![BlobStore, SearchIndex];
        blob.scope.as_mut().unwrap().storage_boundary = BlobStore;
        let sparse = cut(vec![local.clone(), blob.clone()]);
        let deadline = 1 + 7 * 86_400_000;
        let waiting = propagation::evaluate(&sparse, at(deadline - 1), None).unwrap();
        assert_eq!(waiting.state(), "waiting");
        assert_eq!(waiting.timed_out(), 0);
        let late = propagation::evaluate(&sparse, at(deadline), None).unwrap();
        assert_eq!(late.state(), "incomplete");
        assert_eq!(late.timed_out(), 2);
        assert!(late.manifests.contains(empty_peer));
        assert_eq!(late.boundaries, vec![(peer, SearchIndex)]);
        let mut empty = local.clone();
        empty.issuer_id = empty_peer.clone();
        empty.outcome = NoApplicableBoundaries;
        empty.scope = None;
        empty.erased_classes = None;
        empty.applicable_storage_boundaries.clear();
        let mut entries = vec![local, blob.clone(), empty];
        let window = std::num::NonZeroU64::new(10);
        let remaining = cut(entries.clone());
        let progress = propagation::evaluate(&remaining, at(11), window).unwrap();
        assert_eq!(progress.timed_out(), 1);
        assert_eq!(progress.boundaries, vec![(peer, SearchIndex)]);
        let mut hold = blob;
        hold.receipt_id = id(2);
        hold.scope.as_mut().unwrap().storage_boundary = SearchIndex;
        hold.outcome = BlockedByLegalHold;
        hold.legal_hold_ref = Some(arkret_canonical::canonical_sha256(&"hold").unwrap());
        hold.completed_at = at(15);
        entries.push(hold.clone());
        let blocked = cut(entries.clone());
        let progress = propagation::evaluate(&blocked, at(15), window).unwrap();
        assert_eq!(progress.state(), "converged");
        assert_eq!(progress.timed_out(), 0);
        assert!(!progress.completed);
        let read = |rows| {
            page(
                &stored,
                None,
                ErasureState::ErasurePending,
                Some(seal.clone()),
                verified_receipt_winners(rows, home, home).unwrap(),
                at(16),
                &ArkretConfig {
                    erasure_propagation_window_ms: window,
                    ..Default::default()
                },
            )
            .unwrap()
            .0
        };
        assert_eq!(
            read(entries.clone()).erasure_state,
            ErasureState::ErasurePending
        );
        let mut release = hold;
        release.receipt_id = id(3);
        release.supersedes_receipt_id = Some(id(2));
        release.outcome = PartiallyCompleted;
        release.legal_hold_ref = None;
        entries.insert(0, release);
        assert_eq!(
            read(entries.clone()).erasure_state,
            ErasureState::ErasurePending
        );
        entries[0].outcome = Completed;
        let ready = read(entries.clone());
        assert_eq!(ready.erasure_state, ErasureState::Completed);
        assert_eq!(ready.receipts.len(), 4);
        assert!(ready.receipts.contains(&entries[0]));
        assert!(!ready.receipts.contains(entries.last().unwrap()));
        entries.reverse();
        assert_eq!(read(entries), ready);
    }
}
