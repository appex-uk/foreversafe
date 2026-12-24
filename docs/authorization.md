# Hosted identity and authorization: draft design

**Status: a design for TASK-048, approved 2026-12-17 (section 11). Nothing here is implemented.** It builds on [threat-model.md section 7](threat-model.md#7-phase-3-hosted-deployment-threat-model) and
the storage protocol in [format.md section 12](format.md#12-hosted-storage-and-synchronisation-draft-design-phase-3).

Decisions already taken: one organisation per deployment; external IdP (OIDC) and service-managed accounts; the vault
owner owns the whole vault and administers sharing, and a collaborator manages only their compartment's content (D-1);
keys stay per compartment and users move or share key files themselves, so the service binds no account to a key
(D-3); no read-only role in the first release (D-15, TASK-066); names and contents are encrypted and the service sees the
relationship graph (D-9 default).

## 1. Three layers, three questions

| Layer | Question | Decided by | Failure means |
|---|---|---|---|
| Authentication | Which account is calling? | IdP assertion or service-managed credential, then a session | 401 |
| Authorization | May this account touch this object? | The relationship store (ReBAC), checked on every request | 404 or 403 |
| Cryptographic authority | May this write be accepted as the vault's content? | A signature by the owner or an authorised key, verified by the service on public fields and again by clients | 422, or rejected by clients |

An account that passes the first two layers but holds no key can fetch ciphertext and metadata and cannot read or
write content. A key holder whose account is removed is stopped by the second layer on the service, and by nothing
else against a copy already obtained.

## 2. Principals and roles

| Principal | Is | May | May not |
|---|---|---|---|
| Account | A person's identity in the service: internal `account_id`, a state, and exactly one authentication method | Sign in, see its own relationships, create vaults within quota | Act without an active state |
| Vault owner | An account with the `owner` relationship to a vault, one per vault | Everything on that vault: root, all records, relationships, history, restore, delete | Be removed or transferred in the first release (see 3.6) |
| Compartment collaborator | An account with the `collaborator` relationship to one compartment | Read the latest version of that record and append signed events to it | See other records or the root, see other collaborators' accounts, read history, share onward, change relationships |
| Organisation administrator | An account with the org `admin` role | Provision, suspend and deprovision accounts; set quotas, retention and authentication policy; suspend a vault; read the audited offboarding view (4.4) | Read or write any object, create or edit relationships on a vault, grant themselves access |
| Security auditor *(optional)* | An account with the org `auditor` role | Read the service's audit log | Anything else |
| Service operator | Infrastructure staff, no application role | Nothing through the API | Content, keys; their database and host access is analysed as HT-40 |
| Anonymous | No session | Sign-in and health endpoints | Anything else |

Collaborator is the word used here for what the vault format calls a recipient; "tenant" is not used because this is a
single-organisation deployment.

## 3. Identity lifecycle

### 3.1 Account record

```
account_id        random UUID, immutable, the only key used for authorization and relationships
state             invited | active | suspended | deprovisioned
auth_method       idp(issuer, subject)  |  local(credential)
display_name, email   attributes only; never used for authorization or linking
created_at, state_changed_at, last_auth_at
```

For an IdP account the identity is the pair **(issuer, subject)**, never the email, username or any display claim.

### 3.2 States

```
          invite accepted               admin suspends
 invited ---------------> active <---------------------> suspended
    |                        |                               |
    | invite expires         | admin deprovisions            | admin deprovisions
    v                        v                               v
 (removed)             deprovisioned  <----------------------+
                         (terminal; identity never reused)
```

- Only `active` accounts pass authorization. Any other state is denied on the next request, whatever the token says.
- `deprovisioned` is terminal. Its `account_id` and (issuer, subject) are never reassigned.

### 3.3 Provisioning (D-8)

- **No self-registration and no just-in-time creation.** An administrator creates an account in `invited` state, or a
  SCIM or similar feed does in a later release. The invitation is a one-time token bound to that account, valid seven days.
- **IdP accounts.** On first sign-in with the invitation, the verified (issuer, subject) is bound to the account.
  Afterwards only that pair signs in. A token from an unknown pair, or with the right email and a different subject,
  is rejected (A-13, A-14).
- **Local (service-managed) accounts.** The invitation sets a credential. A passkey or WebAuthn credential is
  preferred; a password is allowed only with a reviewed memory-hard hash and mandatory MFA (TOTP or WebAuthn).
  Throttling, lockout and breached-password checks are part of TASK-052.
- **One authentication method per account**, and no linking of a local account to an IdP identity by email or by any
  attribute. Moving an account between methods is an administrator action that issues a new invitation (HT-11).

### 3.4 Sessions and tokens

- Browser: server-side session with a short idle timeout and an absolute lifetime. Desktop: OAuth with an access token of
  at most ten minutes and rotating refresh tokens.
- A token only authenticates. **Authorization is evaluated on every request**, including the account's state, so a
  suspension or deprovisioning takes effect on the next request and not when a token expires.
- Suspension and deprovisioning also revoke sessions and refresh tokens at once.
- For an IdP account the service requires a recent `auth_time` (or the equivalent) for sensitive actions (3.5).

### 3.5 Step-up authentication

Creating or removing a collaborator relationship, deleting a vault or compartment, and restoring an old version
require authentication within the last five minutes, with MFA for local accounts and a `max_age` re-authentication for
IdP accounts. Without it the service answers 401 with a step-up indication (A-20). This limits what a stolen session
can do (HT-8); it does not stop an attacker who holds the user's second factor. Deleting a record, pruning history and
any commit that deletes an object also need it; the exact list per operation is in
[hosted-api.md section 3](hosted-api.md#3-operations-and-who-may-call-them). An owner-key replacement does not rely on a
session at all: the service holds it for a delay and only a signature from the current owner key can cancel it
([hosted-api.md 8.5](hosted-api.md#85-owner-key-replacement-d-23)), because a session alone cannot prove key possession.

### 3.6 Deprovisioning and offboarding

When an administrator suspends or deprovisions an account the service, in one transaction:

1. Sets the state and revokes all sessions.
2. For every compartment where the account is a collaborator: marks the relationship inactive and the compartment
   `rotation_pending`, and notifies the vault owner, because that person held a key (format.md 12.6, D-14).
3. For every vault the account owns: marks the vault `orphaned`, keeps its data for the retention period, and **requires
   the administrator to acknowledge**, per vault, that nobody can administer or recover it through the service
   (D-5). The administrator is shown the list before confirming.

There is no ownership transfer in the first release: the owner key is a person's key file. If the organisation needs
a vault to outlive its owner, it must plan that before creating the vault, for example with a recovery circle (IG-11).
Transfer is listed in section 12.

### 3.7 Credential and MFA reset

An administrator can reset a local credential or MFA factor for an account. A reset restores service access only and
**never touches any key**: key files are not held by the service. Every reset is audited, notifies the account, and
requires the account to re-authenticate and pass step-up before any sensitive action for 24 hours (HT-13).

## 4. Authorization model

### 4.1 Types, relations and permissions

A fixed schema (versioned, in configuration) of three object types and two relations. Written in a Zanzibar-style
notation:

```
type account
type vault
  relation owner:         account        # exactly one
type compartment
  relation vault:         vault          # the parent, set at creation
  relation collaborator:  account        # zero or more

permission root.read, root.commit, vault.delete, vault.history,
           relationship.manage, record.create, record.delete,
           record.restore, record.history              = vault.owner
permission record.read, record.append                  = vault.owner  OR  compartment.collaborator
```

Rules of the model:

- **The owner reaches every compartment of their vault through the `vault` relation.** That mirrors Phase 2: the
  owner can open all records.
- **No groups, no nested usersets, no inheritance beyond that one edge, no delegation, no onward sharing.** Because the
  schema has no recursion, evaluation is at most two lookups and cannot loop (HT-15).
- **Deny overrides allow, and only account and vault state deny.** An account that is not `active` or a vault that is
  `suspended` is denied everything.
- **Roles do not substitute for relationships.** The org `admin` and `auditor` roles grant no object permission.
- A collaborator can read **only the latest version** of a record. Older versions are owner-only: a newly enrolled key
  could otherwise decrypt earlier versions sealed under the same DEK (format.md 12.6).
- Write permission is necessary but not sufficient. `record.append` also needs a valid signature by an authorised key,
  checked on public fields (format.md 12.6). A rogue relationship edge without a key cannot write.

### 4.2 Relationship store

Relationships are tuples `(object, relation, subject)` with a creator, a time and an `active` flag. They live in the
**same transactional store as the object versions** (D-17), so a permission check and the write it protects
see one consistent state. An external ReBAC engine is deferred until groups or delegation are needed; the schema above
is written so it can be exported to one.

Relationship changes are made only through the API by the vault owner (step-up required), never by administrators. Every
change is logged with the actor, object, subject and time, and the affected account is notified.

### 4.3 Consistency and revocation rules

| Rule | Requirement |
|---|---|
| C1 | A write takes a shared lock on the relationship it relies on, and a revocation takes an exclusive lock, in one store. A revocation that commits first makes any later-committing write fail; a read already in flight may complete. This removes the "new enemy" ordering problem (HT-16). |
| C2 | No allow decision is cached beyond one request. |
| C3 | If the relationship store or the account lookup is unavailable or errors, the answer is 503. There is no fallback to allow (HT-17). |
| C4 | Removing a collaborator relationship denies service access at once and marks the compartment `rotation_pending`. The owner client is prompted to retire the keys that person held. Until a record with a higher `policy_generation` is committed the flag stays. Writes are accepted and flagged, the owner is notified, and writes block after an operator-set limit (D-14). |
| C5 | Removing a relationship does not revoke any key and cannot undo anything already copied (HT-20). |
| C6 | The owner relationship cannot be removed or reassigned in the first release (A-19). |
| C7 | Deleting a compartment or vault is owner-only, soft first, with retention before hard deletion. |

### 4.4 What each role can see

| Role | Sees |
|---|---|
| Owner | Their vaults, the relationships on their compartments with each collaborator's display name, version history, each record's service-side status (`rotation_pending`) |
| Collaborator | The list of compartments they may access (ids and vault ids), the latest version of each. Not the other collaborators' accounts, not the root, not other records |
| Administrator | Accounts, states, quotas, usage. For an account being suspended or deprovisioned only, a read-only offboarding view of that account's relationships (owned vaults, collaborations). Each such read is audited and needs a stated reason (D-18). Never object contents |
| Auditor | The service audit log |

- To share, the owner looks an account up by **exact email or handle**. There is no directory listing, results show
  only the display name, and lookups are rate limited, so the account list is not enumerable by users (HT-5).
- Accounts without a relationship to an object get **404** for it, not 403, so its existence is not revealed (A-2).
  403 is used only when the account has a relationship but lacks the permission.

## 5. Access-control matrix

`R` read, `W` write or commit, `D` delete, `M` manage relationships. A dash means denied. Every cell is also subject to
the account being `active`, the vault not being `suspended`, and the checks in 4.3.

| Object and action | Anonymous | Account, no relationship | Collaborator | Owner | Org admin | Auditor |
|---|---|---|---|---|---|---|
| Create a vault | - | allowed within quota (D-19) | allowed | allowed | allowed | allowed |
| `root` read and commit | - | 404 | 404 | R, W | 404 | 404 |
| `record` read latest | - | 404 | R | R | 404 | 404 |
| `record` append | - | 404 | W, only with a valid key signature | W | 404 | 404 |
| `record` history and old versions | - | 404 | 403 | R | 404 | 404 |
| `record` restore, create, delete | - | 404 | 403 | W, D | 404 | 404 |
| Relationships on a compartment | - | 404 | 403 | M with step-up | 404 | 404 |
| Delete a vault | - | 404 | 404 | D with step-up, soft | 404 | 404 |
| Suspend a vault | - | - | - | - | allowed, audited | - |
| Account state, quotas, retention, MFA policy | - | - | - | - | allowed | - |
| Reset a credential or MFA | - | - | - | - | allowed, audited | - |
| Offboarding view of an account | - | - | - | - | allowed with reason | - |
| Service audit log | - | - | - | - | - | R |

## 6. Authentication-to-key binding

**By decision (D-3) the service binds no account to any key.** There is no device registry and no key directory. The
service knows "account X may write compartment R". The vault knows "key K (fingerprint, name) is a slot of R". Nothing
asserts that X holds K. Consequences, stated so they are not rediscovered:

- Sharing is two owner actions in one flow: add the relationship for the account, and enrol the key (format.md 12.4). The
  UI asks the owner for both and warns that they are independent.
- A shared or copied key file works for anyone who also has a relationship. Without a relationship its holder is stopped by
  the service (not by the cryptography).
- Attribution joins two records: the signed event names the **key**, the service log names the **account** that
  submitted the write (IG-12, format.md P-15). Neither is proof of a person.
- When a relationship is removed, the owner picks which keys to retire; key names such as `alice-laptop` are what make
  that choice possible. If the owner is unsure, retiring every key but their own is available.
- Account takeover gives an attacker the account's relationships, so they can fetch ciphertext and metadata. Without a key
  they cannot read content or write (HG-6, HT-8). The residual risk is a hurried owner enrolling a key the attacker
  supplies (HT-9), which is a verification problem handled in TASK-049.

## 7. Hosted authentication HTTP boundary

The hosted authentication implementation in `internal/auth` exposes IdP, local-password and invitation session entry
points. IdP sign-in accepts only an issuer/subject pair already bound to an active account; email and display-name
claims are never identity. Local passwords use Argon2id and are subject to a five-failure, fifteen-minute lockout.

Browser sessions use `__Host-fs_session` and a separate `Csrf-Token` header. Unsafe requests require both. A sensitive
action needs authentication within five minutes and returns `WWW-Authenticate:
error="insufficient_user_authentication", max_age="300", code="step_up_required"` otherwise.

Accounts and sessions may be persisted to two mode-`0600` JSON snapshots. Authentication state is loaded at startup;
session and account changes are atomically renamed to their snapshot. This is a single-organisation implementation
boundary, not a production database or key-management system.

Passkeys/WebAuthn are explicitly unavailable in the first HTTP implementation. Their endpoint returns `501
passkey_unavailable`; local accounts still require MFA and are not permitted to disable it. A future implementation
must use verified attestation, challenge replay protection and cryptographic credential verification, not a shared
password or bearer token as a passkey substitute.

## 8. Failure behaviour

| Situation | Behaviour |
|---|---|
| No or invalid session | 401 |
| Valid session, account not `active` | 401, session revoked |
| No relationship to the object | 404 |
| Relationship exists, permission lacking | 403 |
| Sensitive action without step-up | 401 with a step-up indication |
| Relationship store or account lookup unavailable | 503, never allow |
| Version conflict | 409 (format.md 12.6) |
| Body fails the public-field checks | 422 (format.md 12.6) |
| Quota or rate limit | 429 |

## 9. Audit events the service must record

Authentication success and failure; session creation and revocation; step-up; account creation, invitation, state
changes and deprovisioning acknowledgements; credential and MFA resets; relationship create, remove and denied attempts;
every administrator offboarding read with its reason; vault and compartment suspend and delete; each accepted object
write with account, object, version and body hash; each rejected write with its reason. Events never contain item
data, names, tokens, keys or request bodies (HT-41). Retention and access follow D-10 and TASK-061.

## 10. Escalation paths checked

| Path | Why it fails |
|---|---|
| Collaborator makes themselves owner or adds a collaborator | The API exposes no such operation, and `relationship.manage` needs `vault.owner` |
| Administrator grants themselves access | Administrators cannot write relationships; a direct database edit gives ciphertext only, and the service needs a key signature to accept a write |
| Collaborator reaches a record of another vault by guessing ids | Objects are addressed by (vault id, compartment id) and checked as a pair (A-16); no relationship gives 404 |
| A removed account with a valid token | Authorization is per request, so the next call fails (A-9, A-11) |
| Relationship cycles or inheritance chains | The schema has no recursion |

## 11. Walk-through cases

Each case states the expected result. TASK-053 and TASK-052 implement them as tests.

| ID | Case | Expected |
|---|---|---|
| A-1 | Any object request with no session | 401 |
| A-2 | An active account with no relationship reads or writes a record | 404 in both cases |
| A-3 | A collaborator reads their record, then asks for an older version | 200 for the latest, 403 for history |
| A-4 | A collaborator appends a valid event, then one signed as the owner, then writes to a different record | 200, then 422, then 404 |
| A-5 | A collaborator tries to add another collaborator | 403 |
| A-6 | The owner of vault V requests the root of vault W | 404 |
| A-7 | An administrator requests a root or record, tries to add a relationship, then suspends an account | 404, 403, then the account's next request is 401 |
| A-8 | A relationship is inserted directly in the database for an administrator's account | The account can fetch ciphertext; a write is rejected for lack of an authorised key; the tuple change appears in the audit and reconciliation reports it |
| A-9 | A write is in flight while the owner removes that collaborator | Whichever commits first decides; if the removal commits first the write fails; a read already in flight completes |
| A-10 | The relationship store is down | 503 for every object request; no allow |
| A-11 | A deprovisioned collaborator presents a valid refresh token | 401; their compartments are marked `rotation_pending` and the owners notified |
| A-12 | An owner is deprovisioned | The administrator must acknowledge each orphaned vault; the vault is retained; collaborators' writes continue and are flagged |
| A-13 | An IdP token has the email of an existing local account | Rejected: no account matches (issuer, subject) and there is no linking by email |
| A-14 | An IdP reuses a subject for a different person | Rejected unless an administrator re-binds the account; deprovisioned subjects are never reassigned |
| A-15 | An invitation token is used twice or after expiry | Rejected |
| A-16 | A collaborator on vault V requests their compartment's id under vault W | 404 |
| A-17 | A removed collaborator gives their key file to an accomplice who has a relationship | The accomplice can write; attribution shows the key name and the accomplice's account. Documented residual (D-3) |
| A-18 | A collaborator adds themselves to another compartment | No operation exists; 404 or 403 |
| A-19 | An owner tries to remove or reassign their own owner relationship | Rejected |
| A-20 | Relationship removal without recent authentication | 401 with step-up |
| A-21 | An account tries to find other accounts by listing or by many lookups | No listing; exact match only; rate limited with 429 |

## 12. Decisions

Approved 2026-12-17:

| ID | Decision |
|---|---|
| D-8 | Identity policy as in 3.3 to 3.7: administrator provisioning with no self-registration or just-in-time creation; one authentication method per account and no linking by email; MFA mandatory for local accounts with passkeys preferred; credential and MFA resets never touch keys; session lifetimes and step-up as written. |
| D-17 | Scope of the model: the relationship store sits in the same transactional store as the objects; no groups, nesting, delegation, onward sharing or ownership transfer in the first release. |
| D-18 | Administrator visibility: an audited, reasoned, read-only view of one account's relationships during offboarding, and nothing broader. |
| D-19 | Any active account within quota may create vaults; an administrator can restrict this later. |

## 13. Out of scope for the first release

Groups and nested membership; delegated or onward sharing; ownership transfer and an organisation-held owner role; a
read-only collaborator (TASK-066); service accounts and API keys (they would need keys); multi-organisation tenancy
(this design has one organisation per deployment and would need an organisation boundary in every tuple); SCIM
provisioning; an external ReBAC engine.
