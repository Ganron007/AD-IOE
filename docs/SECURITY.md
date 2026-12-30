# ADIOE Security Model and Threat Model

## 1. Purpose and scope

ADIOE processes sensitive Windows/AD evidence and can perform powerful authorized operations. This document defines the security boundaries the implementation enforces, the assumptions operators must satisfy, and the limitations that remain visible rather than hidden.

The product covers Active Directory and Windows only. IBM i / AS/400 and EBCDIC code paths are excluded.

## 2. Assets

- NTDS/SAM/LSA secrets, DPAPI material, Kerberos tickets, private keys, passwords, and NTLM challenge responses.
- Workspace integrity: evidence manifests, SQLite entities/findings, reports, and the hash-chained audit log.
- Operator credentials and engagement authorization metadata.
- Lab/host availability and correctness of collection results.

## 3. Trust boundaries

1. **Evidence boundary** — files, PCAPs, registry hives, LDAP snapshots, and remote responses are untrusted input. Parsers must reject malformed/truncated data and never execute content.
2. **Workspace boundary** — a workspace is a local evidence container, not an encrypted enclave. Files are protected by OS permissions; secrets require explicit export/vault handling.
3. **Policy boundary** — `internal/core/policy` is fail-closed. Unknown profiles, missing engagement authorization, out-of-scope targets, missing `--authorized`, and missing `--confirm` are denied.
4. **Provider boundary** — only `internal/adapters` may import Manticore or `winacl`. Core and pack code consume ADIOE-owned types.
5. **Pillar boundary** — investigator binaries link only read-side adapter packages (`smb/read`, `rpc/read`, `directory/read`, `kerberos/ticket`, `keycred`, base `acl`). Mutating subpackages (`acl/modify`, `keycred/compose`) and write/relay/server code are linked only into operate/emulate binaries.
6. **Network boundary** — live commands require scoped workspaces. Default unit tests use fixtures and fake/in-memory transports; integration tests are environment-gated.

## 4. Enforced invariants

- Every operate capability executes through `oprun.Execute` / `oprun.ExecutePinned` or an equivalent gate + audit path.
- `oprun` commits a `started` audit record before target-side effects and a final record on every success/error path; it aborts if the started record cannot be written.
- `--dry-run` performs policy evaluation and audit only; it performs no network I/O.
- Destructive mutations require flag-only `--confirm` (no TTY prompts). Arbitrary raw RPC invocation, relay, and shadow-credential removal (without a specific identifier) are classified destructive. Scenario YAML steps with `confirm: true` execute destructively only when the operator also passes CLI `--confirm`; reserved flag keys are rejected.
- Audit records store summaries and redacted arguments, never passwords, hashes, tickets, private keys, or raw NTLM responses. Redaction is conservative for key/hash/stub/command/data families.
- Findings require evidence references. KeyCredentialLink private key material is rejected and never stored; key fingerprints are SHA-256 over public material only.
- Manifest artifacts are SHA-256 hashed and the audit log is hash-chained. `Verify` detects record edits and middle deletions, but without a signed external checkpoint it cannot detect truncation of the audit suffix or a semantically valid database rewrite.
- Workspace directories are created `0700` and workspace/audit/manifest files `0600` on platforms that enforce POSIX permissions; ingested artifacts and saved hives are tightened to `0600`.
- Secret exports are explicit and written with mode `0600` on platforms that enforce POSIX permissions. Pre-existing destination modes are tightened on the paths that use the shared secure write helpers.
- ACL reads and writes send `LDAP_SERVER_SD_FLAGS_OID`; reads request owner/group/DACL and writes are DACL-only, so a privileged modify cannot silently clear the SACL.
- Manticore is vendored read-only; CI fails if provider imports appear outside `internal/adapters` or IBM i imports appear in project code.

## 5. Secret handling

Secret material is printed to stdout only when the user explicitly invokes a secret-producing command (for example `dcsync`, `gmsa`, `unpac`, or `dpapi decrypt`). Reports and findings contain fingerprints/metadata rather than raw secrets.

The optional vault uses Argon2id + AES-256-GCM in `ADIOEV2` envelopes: Argon2id `time`/`memKiB`/`threads` are stored in the AAD-authenticated header and bounded before derivation, `ADIOEV1` envelopes remain decrypt-compatible, writes are atomic `0600` (`internal/core/fsutil`), and derived keys are cleared after use. The passphrase is prompted with `x/term.ReadPassword` and is never stored. On Windows, `0600` is best-effort because the OS uses ACLs; operators must restrict the containing directory. `--save-secrets` merges explicit secret-producing command outputs into `vault.bin` in the workspace. Decoy/listener NTLM capture emits crackable Hashcat `5500`/`5600` lines only with explicit `--export-hashes` (default metadata/challenge only); `relayops relay --export-hashes` writes Manticore-rendered lines to an atomic `0600` file.

## 6. Protocol and parser risks

- **PCAP/PCAPNG:** the custom reader supports classic PCAP, PCAPNG sections/IDBs/EPBs/SPBs, Ethernet/SLL/raw-IP, full 32-bit link types (including SLL2 276), IPv4/IPv6, modular TCP sequence wraparound reassembly, and UDP name-service/Kerberos messages. Protocol events use Manticore SMB2 header, DCE/RPC PDU, SPNEGO/NTLM, Kerberos AS-REP/TGS-REP, and LLMNR/NBNS decoders. PCAPNG `if_tsresol`/`if_tsoffset` options are not interpreted; timestamps use the default microsecond unit. Stream reassembly remains best-effort for gaps/retransmissions. Capture ingestion enforces packet/flow/stream/event/total-input/global-reassembled-byte budgets (default 128 MiB reassembled) and fails closed with `LimitError`; full incremental PCAP/PCAPNG streaming, `capscope` event-sink migration, CLI limit flags, and `if_tsresol` remain deferred Post-1.0.
- **DPAPI:** the offline module supports common SHA1/SHA512 HMAC derivations, 3DES/AES-256 master-key and blob decryption, password/SID and NT/SHA1 hash derivation, and RSA domain backup-key unwrap. It is not a complete implementation of every Windows DPAPI credential-history/protected-users variant. Master-key section lengths are bounds-checked, iteration counts are capped at 1,000,000, and CBC input is validated before decryption.
- **ESE/NTDS:** `ntds.dit` is parsed by the read-only vendored ESE implementation. Adversarial databases can still trigger parser panics or hangs inside that dependency; ADIOE reports errors but cannot repair the vendored parser without a Manticore upstream fix.
- **LDAP/RPC:** curated wrappers depend on the vendored Manticore API and server behavior. Plain-TCP non-anonymous NTLM LDAP binds enable `SetNTLMSealing()`; plain-TCP Kerberos binds use Manticore's default SASL sealing. Live success paths require lab validation; failure paths and policy behavior are unit-tested.
- **Scope evaluation:** `Gate.Authorize` resolves every A/AAAA record, applies exclusions to all resolved addresses, enforces `Scope.Ports`, and returns pinned endpoints. `netenum`, `winops`, `adops`, `kerbops`, `adcsops`, relay/poison/decoy listeners, and `adsnap` plain/Kerberos LDAP use approved pinned endpoints; pinned LDAP preserves the logical hostname for Kerberos SPN and NTLM TargetName; packs are mechanically forbidden from direct `net.Dial`/`net.Listen`. **Verified LDAPS/StartTLS residual:** per final Option A decision, verified TLS validates resolved addresses at authorization time but dials the logical hostname because Manticore derives TLS `ServerName` from the dial host; DNS rebinding remains possible there until upstream Option C (`SetTLSServerName`/`SetDialHost`) or an adapter-level pinned TLS dialer with CBT preservation. Redirects/referrals are not yet revalidated. `--dry-run` uses lexical `Preview` with no DNS or target I/O.
- **ADCS:** LDAP posture is data-driven. HTTP web enrollment is detected only when explicitly marked by the operator or present in collected data; ADIOE does not implement an HTTP enrollment client.
- **Relay:** SMB2 and DCE/RPC relay modes use Manticore's cross-session/bind relay seams. Because the relay never learns the victim's session key, outbound relayed sessions are unsigned and cannot succeed against targets requiring SMB signing or DCE/RPC integrity/privacy. This is a protocol limitation, not a hidden fallback. Relay attempts are deduplicated by `(domain,username,target)` unless `--no-dedup`; exec services use a configurable `--service-name` and Manticore's `CreateAndRun` removes the temporary service after run. Raw TCP RPC (`--transport tcp --port`) requires an explicit approved port.
- **Decoy:** listeners bind only after the policy gate. Events may contain claimed identities and NTLM metadata in the explicitly selected JSONL output; that file must be treated as secret. Crackable Hashcat 5500/5600 `hashcat_line` values are omitted unless `--export-hashes` is explicitly supplied; relay hash export writes an atomic `0600` file.

## 7. Operational requirements

- Run live tools only against systems you own or are explicitly authorized to test.
- Use engagement workspaces with narrow host/domain scope and time-bounded authorization.
- Prefer lab validation for relay, coercion, ADCS request, PKINIT, DPAPI, and live LDAP/RPC workflows.
- Protect exports, JSONL capture files, PFX/private keys, and workspace directories with OS ACLs.
- Rotate credentials after any suspected exposure.
- Review generated SBOMs and third-party notices before redistribution.

## 8. Verification status

Implemented and verified locally:

- Pure-Go `CGO_ENABLED=0` build, vet, full default test suite, shuffled test suite, and race tests for the core workspace/policy/CLI packages.
- Import-boundary and IBM i exclusion tests.
- Read-only investigator dependency graphs verified with `go list -deps` after the adapter read/write split.
- Policy denial/dry-run/audit-chain tests across operate tools, including mandatory pre-execution audit records.
- Offline fixture/vector tests, synthetic ACL/ADCS/DPAPI/capture tests, and CLI workflow tests.
- Release script syntax and bundle composition are exercised in CI/release workflows; actual signed artifacts require maintainer signing credentials.

Not claimed as locally live-validated:

- Real AD/KDC/CA/SMB endpoints, relay target flows, and platform-specific signing. These remain lab/release-environment validation activities, not unimplemented code paths.

Known remaining hardening items include the verified-LDAPS/StartTLS hostname-dial residual, redirect/referral scope revalidation, anchored verification, deeper ADCS/AD producer fields, activity-detection producers, workflow gaps, SARIF 2.1.0, and post-1.0 capture work (fully incremental PCAP/PCAPNG streaming, `capscope` event-sink migration, CLI capture limit flags, and PCAPNG `if_tsresol`). Global CLI/vault/YAML wiring, vault v2, capture decoder modernization/activity-rule accuracy, and relay/audit/Hashcat-export polish were completed in Pre-Test Batch B.
