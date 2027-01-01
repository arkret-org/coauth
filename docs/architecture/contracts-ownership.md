# Coauth product contract ownership

This ledger covers the public Rust types intentionally shared through
`coauth-account-types` and `coauth-admin-types`. These crates own only
`/_coauth/*` product surfaces. Arkret protocol types remain owned by
`arkret-rust-sdk`; endpoint DTO fields reuse SDK models where the spec defines
them.

The producer is the Coauth backend unless noted otherwise. “Codmin” means the
type is part of the deployment-local administration boundary, not a public
Arkret protocol commitment.

## `coauth-account-types`

| Module | Public types | Confirmed consumers | Ownership and spec/SDK conclusion |
| --- | --- | --- | --- |
| `lib` | `LoginReqBody`, `LoginOutcome`, `PostAuthAction`, `AccountAction`, `ViewerInfo`, `LogoutOutcome`, `ProvidersOutcome`, `CurrentAccountInfo`, `ProviderInfo`, `LinkedAccount`, `LinkedAccountsOutcome`, `UnlinkOutcome`, `UpstreamLinkFieldErrors`, `UpstreamLinkActionOutcome`, `ChannelAvailability`, `ChannelPreference`, `NotificationPreferencesOutcome`, `UpdateNotificationPreferencesOutcome`, `RegisterInput`, `RegisterOutcome`, `ChangeRegistrationEmailOutcome`, `RecoveryStatusOutcome`, `RecoveryTicketStatusOutcome`, `DeviceLinkOutcome`, `PageInfo` | Coauth backend and frontend; templates and data/storage persist `PostAuthAction` for login/registration flow resume; Codmin consumes `LogoutOutcome` | Coauth account UI/session workflow DTOs. Protocol session-grant payloads are not redefined here; these are product response projections and UI workflow envelopes. `PostAuthAction`/`AccountAction` are the post-authentication continuation envelope shared across login, registration, OAuth-approval, device-code, and upstream-link flows; `RegisterInput` is the request body for `/_coauth/account/auth/register`; `UpstreamLinkActionOutcome`/`UpstreamLinkFieldErrors` are the closed response for `/_coauth/account/self/upstream-oauth/link/{id}`. |
| `passkey` | `PasskeyAccountHint`, `PasskeyRegisterStartRequestBody`, `PasskeyRegisterFinishRequestBody`, `PasskeyAuthFinishRequestBody`, `PasskeyRegisterStartOutcome`, `PasskeyRegisterFinishOutcome`, `PasskeyAuthStartOutcome`, `PasskeyAuthFinishOutcome`, `PasskeySummary`, `PasskeyListOutcome`, `PasskeyRenameRequestBody`, `PasskeyMutationOutcome` | Coauth backend and frontend | Coauth passkey ceremony and self-service lifecycle DTOs for `/_coauth/account/auth/passkey/*` and `/_coauth/self/passkeys`; browser WebAuthn objects remain opaque JSON owned by the WebAuthn ceremony, not Arkret wire types. Credential public keys and full credential ids are never exposed by these projections. |

| `lib` viewer | `ViewerOutcome`, `Viewer`, `AnonymousViewer`, `ViewerUser`, `PrincipalUser`, `ViewerUserProfile`, `PatchViewerProfileOutcome`, `EmailAuthStatusOutcome`, `OAuthClientDetail`, `SecuritySummaryOutcome`, `SiteConfigOutcome`, `BootstrapAdminStatus` | Coauth backend and account frontend | Account UI projections and deployment bootstrap state; no independent Arkret wire models. Principal identity fields remain projections of SDK-owned identities. |
| `lib` sessions | `ViewerSession`, `BrowserSession`, `UserAgent`, `DeviceType`, `AuthenticationInfo`, `AppSession`, `OAuthClient`, `Session`, `EmailConnection`, `EmailEdge`, `BrowserSessionConnection`, `BrowserSessionEdge`, `AppSessionConnection`, `AppSessionEdge` | Coauth backend and account frontend | Browser/account and OAuth session presentation with product pagination. These are not Arkret session grants or protocol device models. |
| `lib` upstream link | `UpstreamLinkState` | Coauth backend and account frontend | Product OAuth linking workflow state, outside Arkret wire authority. |

## `coauth-admin-types`

| Module | Public types | Confirmed consumers | Ownership and spec/SDK conclusion |
| --- | --- | --- | --- |
| `account_admin` | `AdminAccountStatus`, `AdminAccountAttributes` | Coauth backend, Codmin | Product administration projection for `/_coauth/admin/accounts`; no equivalent Arkret protocol DTO. |
| `account_claims_admin` | `ClaimStatus`, `ClaimRecord`, `RevokeClaimRequestBody` | Coauth backend, Codmin | Local claim status, operator view and audited revocation request. |
| `account_claims_admin` | `AdminAccountClaimRecord`, `AdminAccountClaimsOutcome` | Coauth backend, Codmin | Product account-claim inventory; free-form claim payload stays product-local. |
| `audit_admin` | `AuditSignatureStatus`, `AuditEntry`, `AuditFeedOutcome` | Coauth backend, Codmin | Operator audit projection; not an Arkret event or audit-envelope replacement. |
| `bridge_admin` | `AdminBridgeDescribe`, `AdminBridgeRiskActionExamples`, `AdminBridgeRiskActionProposalExample`, `AdminBridgeRiskActionApprovalExample`, `AdminBridgeRiskActionExecuteExample` | Coauth backend, Codmin | Typed `/_coauth/admin/bridge/describe` product discovery and request examples. Rollout versions, TODOs, and storage implementation metadata are forbidden. |
| `collaboration_capability_admin` | `CapabilityActionId` (SDK re-export), `CapabilityRiskTier` (SDK re-export), `CollaborationCapabilityTemplate`, `ListCollaborationCapabilityTemplatesOutcome` | Coauth backend | Read-only registry templates. Accepted grants are reviewed through the Station operator query; Coauth has no grant DTO, mirror or fallback. |
| `connector_health` | `ConnectorHealthStatus`, `ConnectorHealthView`, `ConnectorHealthReport` | Coauth backend, Codmin | Deployment connector health projection; no Arkret protocol equivalent. |
| `did_binding_admin` | `DidBindingKind`, `DidBindingState`, `DidBindingVerificationStatus`, `DidBindingResolverMode`, `DidBindingResolverDescriptor`, `AdminAccountDidBinding`, `AdminAccountDidBindingsMeta`, `AdminAccountDidBindingsOutcome` | Coauth backend, Codmin | Coauth DID-binding administration projection. DID values use SDK-owned identifier types at protocol boundaries; lifecycle/UI enums remain product-local. |
| `envelope` | `Resource`, `SelfLinks`, `PaginationLinks`, `PaginationMeta`, `SingleResourceMetaPage`, `SingleResourceMeta`, `SingleResource`, `SingleOutcome`, `PaginatedOutcome` | Coauth backend, Codmin | Coauth admin JSON response envelope; not an Arkret protocol envelope. |
| `health` | `AuthorityHealth`, `Readiness` | Coauth backend, Codmin | Account Authority health and readiness responses expose Station trust and hybrid TLS readiness separately. Codmin reads both indicators for its hardening view. These are deployment diagnostics. |
| `integration_manifest_admin` | `IntegrationManifest`, `IntegrationManifestDependency`, `IntegrationManifestSurface` | Coauth backend, Codmin | `/_coauth/account/integration/describe` product discovery. Only stable service, dependency, and surface data are allowed. |
| `notification_admin` | `NotificationChannelStatus`, `NotificationChannelsOutcome`, `NotificationTemplateEntry`, `NotificationTemplatesOutcome`, `PublishTemplateRequestBody`, `PublishedTemplateOutcome` | Coauth backend, Codmin | Coauth notification operator API; no Arkret protocol equivalent. |
| `organization_admin` | `OrganizationBootstrapAuthorization`, `OrganizationDelegationStatus`, `OrganizationPrincipalControl`, `OrganizationDelegation`, `BootstrapAuthorizationInput`, `BootstrapOrganizationRequest`, `RecordOrganizationDelegationRequest`, `RenewOrganizationDelegationRequest`, `RotateOrganizationControllerRequest`, `IssueOrganizationStatementRequest`, `OrganizationControlView`, `ListOrganizationDelegationsOutcome` | Coauth backend, Codmin | Product control-plane commands and projections. Embedded organization/capability fields reuse SDK collaboration models where specified. |
| `resource_models` | `UserEmail`, `OAuthSession`, `UserSession`, `UpstreamOAuthLink`, `UserRegistrationToken`, `UpstreamOAuthProvider`, `PersonalSession` | Coauth backend, Codmin | Coauth admin resource projections. The create and regenerate responses can carry the newly issued token in `PersonalSession.access_token`. Ordinary session reads omit it. |
| `resource_models` | `CreateRegistrationTokenBody`, `UpstreamProviderRequestBody` | Codmin sends, Coauth backend handles | Operator input for registration tokens and upstream provider configuration. |
| `resource_models` | `CreatePersonalSessionRequest`, `RegeneratePersonalSessionRequest` | Codmin sends, Coauth backend handles | Commands for `/_coauth/admin/personal-sessions` and its `/{id}/regenerate` action. Creation specifies actor, label, scope and optional lifetime. Regeneration accepts only an optional lifetime. Coauth owns token issuance and these admin request shapes. |
| `risk_action` | `AccountRiskActionProposalRequestBody`, `AccountRiskActionApprovalRequestBody`, `AccountRiskActionExecuteRequestBody`, `AccountRiskActionExecuteOutcome`, `AccountRiskActionProposalOutcome`, `AccountRiskActionApprovalOutcome`, `AccountRiskActionCurrentOutcome`, `AccountRiskActionHistoryOutcome`, `AccountRiskActionTransitionRecord` | Coauth backend, Codmin | Durable Coauth operator workflow DTOs; state-store implementation details are not part of the contract. |

| `device_admin` | `DeviceRiskLevel`, `DeviceMfaState`, `DeviceRecord`, `DeviceListResBody`, `RevokeDeviceRequestBody`, `DeviceRevocationStatusView` | Coauth backend, Codmin | Deployment device administration and revocation outcome. These product device records do not replace canonical Arkret device identity or session-grant models. |

### Audited provider-local dependencies

`coauth-admin-types` depends on `coauth-data-model`. This dependency is allowed
because the latter is a storage-neutral model leaf: its dependency closure
contains SDK/schema models, serde/chrono, and optional schema derives, but no
database adapter, network client, queue, repository implementation, or service
crate. The admin contract uses it only for:

- canonical SDK-backed `CapabilityActionId` / `CapabilityRiskTier` identities;
- pure collaboration product-subset rules;
- organization lifecycle enums and explicit domain-record-to-wire mappings.

The full domain grant and organization records are not publicly re-exported by
`coauth-admin-types`. Any new provider-local dependency, or any implementation
dependency introduced transitively beneath `coauth-data-model`, requires a new
audit and allowlist update.

When the spec or SDK adds an equivalent canonical type, the matching local type
must be removed or reduced to a product-only wrapper that directly contains the
SDK type. Adding a public type requires updating this ledger in the same change;
the workspace boundary check rejects missing entries.
