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
5. **Pillar boundary** — investigator binaries link only read-side adapter packages (`smb/read`, `rpc/read`, `directory/read`, `kerberos/auth`, `kerberos/ticket`, `keycred`, base `acl`). Root mutating adapters (`smb`, `rpc`, `directory`, `kerberos`), mutating subpackages (`acl/modify`, `keycred/compose`), and write/relay/server code are linked only into operate/emulate binaries; the boundary test walks transitive first-party dependencies.
6. **Network boundary** — live commands require scoped workspaces. Default unit tests use fixtures and fake/in-memory transports; integration tests are environment-gated.

## 4. Enforced invariants

- Every operate capability executes through `oprun.Execute` / `oprun.ExecutePinned` or an equivalent gate + audit path.
- `oprun` commits a `started` audit record before target-side effects and a final record on every success/error path; it aborts if the started record cannot be written.
- `--dry-run` performs policy evaluation and audit only; it performs no network I/O.
- Destructive mutations require flag-only `--confirm` (no TTY prompts). Arbitrary raw RPC invocation (`rpc call`/`admin rpc`), relay, event-log clear, service/task/registry/file deletion, ACL removal, RBCD clear, and shadow-credential removal (with a specific identifier or explicit `--all`) are classified destructive. Scenario YAML steps with `confirm: true` execute destructively only when the operator also passes CLI `--confirm`; reserved flag keys are rejected.
- Audit records store summaries and redacted arguments, never passwords, hashes, tickets, private keys, or raw NTLM responses. Redaction is conservative for key/hash/stub/command/data families, preserves boolean switches, and masks positional ticketkit secrets. `oprun` commits `started` before effects, records approved `pinned_endpoints`, recovers callback panics into `result="panic"` with exit 1, and fails when the audit write fails.
- Credential secrets can be supplied via `--password-env`, `--password-stdin`, or hidden `--password-prompt`; `x/term.ReadPassword` is restricted to credential/vault passphrase prompts and never used for `--confirm`. Ticketkit secrets are read from stdin or a hidden terminal prompt; positional secrets are rejected.
- Findings require evidence references. KeyCredentialLink private key material is rejected and never stored; key fingerprints are SHA-256 over public material only.
- Manifest artifacts are SHA-256 hashed with single-pass atomic ingest and full-SHA-256 content-addressed dedup; SQLite runs in WAL mode; the audit log is hash-chained with O(1) tail-append validation under OS advisory file locks. `Verify` rejects symlinks/escaping manifest paths, re-hashes manifest entries, recomputes the audit chain, opens SQLite read-only for `integrity_check`, runs `PRAGMA foreign_key_check`, and cross-checks `finding_evidence` against manifest artifact IDs. Without an externally anchored signed checkpoint it cannot detect truncation of the audit suffix or a semantically valid database rewrite (Post-1.0 deferred).
- Workspace directories are created/tightened to `0700` and workspace/audit/manifest files `0600` on platforms that enforce POSIX permissions; ingested artifacts, saved hives, tickets/ccaches, keys, captures and explicit exports use atomic private writes and/or explicit `0600` tightening.
- Secret exports are explicit and written with mode `0600` on platforms that enforce POSIX permissions. Pre-existing destination modes are tightened on the paths that use the shared secure write helpers; report files are non-secret `0644` outputs.
- ACL reads and writes send `LDAP_SERVER_SD_FLAGS_OID`; reads request owner/group/DACL and writes are DACL-only, so a privileged modify cannot silently clear the SACL.
- Manticore is vendored read-only; CI fails if provider imports appear outside `internal/adapters` or IBM i imports appear in project code.

## 5. Secret handling

Secret material is printed to stdout only when the user explicitly invokes a secret-producing command (for example `dcsync`, `gmsa`, `unpac`, or `dpapi decrypt`). Reports and findings contain fingerprints/metadata rather than raw secrets.

The optional vault uses Argon2id + AES-256-GCM in `ADIOEV2` envelopes: Argon2id `time`/`memKiB`/`threads` are stored in the AAD-authenticated header and bounded before derivation, `ADIOEV1` envelopes remain decrypt-compatible, writes are atomic `0600` (`internal/core/fsutil`), and derived keys are cleared after use. The passphrase is prompted with `x/term.ReadPassword` and is never stored. On Windows, `0600` is best-effort because the OS uses ACLs; operators must restrict the containing directory. `--save-secrets` merges explicit secret-producing command outputs (`adforensics`/`adops` exports, `dcsync`/`gmsa`, `kerbops` ticket/roast outputs, `adcsops` cert/key/PKINIT outputs, `ticketkit` hash/convert/gpp with `-w`) into `vault.bin` in the workspace; passphrase prompts use hidden terminal input and are never stored. Decoy/listener NTLM capture emits crackable Hashcat `5500`/`5600` lines only with explicit `--export-hashes` (default metadata/challenge only); `relayops relay --export-hashes [--hashcat-output]` writes Manticore-rendered lines to an atomic `0600` file (default `<workspace>/exports/relay-hashes.txt`).

## 6. Protocol and parser risks

- **PCAP/PCAPNG:** the custom reader supports classic PCAP, PCAPNG sections/IDBs/EPBs/SPBs, Ethernet/SLL/raw-IP, full 32-bit link types (including SLL2 276), IPv4/IPv6, modular TCP sequence wraparound reassembly, and UDP name-service/Kerberos messages. Protocol events use Manticore SMB2 header, DCE/RPC PDU, SPNEGO/NTLM, Kerberos AS-REP/TGS-REP, and LLMNR/NBNS decoders. PCAPNG `if_tsresol`/`if_tsoffset` options are not interpreted; timestamps use the default microsecond unit. Stream reassembly remains best-effort for gaps/retransmissions. Capture ingestion enforces packet/flow/stream/event/total-input/global-reassembled-byte budgets (default 128 MiB reassembled) and fails closed with `LimitError`; full incremental PCAP/PCAPNG streaming, `capscope` event-sink migration, CLI limit flags, and `if_tsresol` remain deferred Post-1.0.
- **DPAPI:** the offline module supports common SHA1/SHA512 HMAC derivations, 3DES/AES-256 master-key and blob decryption, password/SID and NT/SHA1 hash derivation, and RSA domain backup-key unwrap. It is not a complete implementation of every Windows DPAPI credential-history/protected-users variant. Master-key section lengths are bounds-checked, iteration counts are capped at 1,000,000, HMAC verification precedes CBC decryption/unpadding, RSA decryption uses `crypto/rand.Reader`, and CBC input is validated before decryption.
- **ESE/NTDS:** `ntds.dit` is parsed by the read-only vendored ESE implementation. ADIOE wraps parser panics into structured errors, projects `adminCount`/full-SID keys, and bounds CLI activity, but adversarial databases can still trigger hangs inside that dependency; ADIOE cannot repair the vendored parser without a Manticore upstream fix.
- **LDAP/RPC:** curated wrappers depend on the vendored Manticore API and server behavior. Plain-TCP non-anonymous NTLM LDAP binds enable `SetNTLMSealing()`; plain-TCP Kerberos binds use Manticore's default SASL sealing. Kerberos clients wire SMB/pipe-RPC/DRSR/LDAP Kerberos hooks, `KRB5CCNAME` fallback, repeatable `--realm-kdc` mappings, and a pinned KDC resolver that fails unmapped realms closed. Dynamic RPC endpoint ports resolved through EPM are reauthorized through the policy gate before dialing. Live success paths require lab validation; failure paths and policy behavior are unit-tested.
- **Scope evaluation:** `Gate.Authorize` resolves every A/AAAA record, applies exclusions to all resolved addresses, enforces `Scope.Ports`, and returns pinned endpoints. `netenum`, `winops`, `adops`, `kerbops`, `adcsops`, relay/poison/decoy listeners, and `adsnap` plain/Kerberos LDAP use approved pinned endpoints; when Kerberos (`-k`) is enabled in `adsnap`, `netenum`, `adops`, `adcsops`, or `winops`, port-88 KDC endpoints (home KDC and explicit `--realm-kdc` hosts) are authorized/pinned and adapter KDC fields receive pinned IPs while `Host`/`ServerName`/`SPN` remain logical. Pinned LDAP preserves the logical hostname for Kerberos SPN and NTLM TargetName; coercion callback UNC paths are validated/pinned; packs are mechanically forbidden from direct `net.Dial`/`net.Listen`. **Verified LDAPS/StartTLS residual:** per final Option A decision, verified TLS validates resolved addresses at authorization time but dials the logical hostname because Manticore derives TLS `ServerName` from the dial host; DNS rebinding remains possible there until upstream Option C (`SetTLSServerName`/`SetDialHost`) or an adapter-level pinned TLS dialer with CBT preservation. Redirects/referrals are not yet revalidated. `--dry-run` uses lexical `Preview` with no DNS or target I/O.
- **ADCS:** LDAP posture is data-driven. Manager approval (`msPKI-Enrollment-Flag`) and RA signature (`msPKI-RA-Signature`) prerequisites are projected and gate ESC1/ESC2 severity. HTTP web enrollment is detected only when explicitly marked by the operator or present in collected data; ADIOE does not implement an HTTP enrollment client.
- **Relay:** SMB2 and DCE/RPC relay modes use Manticore's cross-session/bind relay seams. Because the relay never learns the victim's session key, outbound relayed sessions are unsigned and cannot succeed against targets requiring SMB signing or DCE/RPC integrity/privacy. This is a protocol limitation, not a hidden fallback. Relay attempts are deduplicated by `(domain,username,target)` unless `--no-dedup`; exec services use a configurable `--service-name` and Manticore's `CreateAndRun` removes the temporary service after run. Raw TCP RPC (`--transport tcp --port`) requires an explicit approved port. `--export-hashes` writes Hashcat lines to an atomic `0600` file.
- **Decoy:** listeners bind only after the policy gate; `started` audit is committed before listeners start and final audit failure is fail-closed. LLMNR/NBNS listeners require explicit local bind/spoof addresses and non-empty name allowlists. Events may contain claimed identities and NTLM metadata in the explicitly selected JSONL output; that file must be treated as secret. Crackable Hashcat 5500/5600 `hashcat_line` values are omitted unless `--export-hashes` is explicitly supplied; relay hash export writes an atomic `0600` file. Scenario cleanup runs only for executed steps (including after failures); destructive YAML steps require both YAML `confirm: true` and CLI `--confirm`, and reserved YAML keys are rejected.

## 7. Operational requirements

- Run live tools only against systems you own or are explicitly authorized to test.
- Use engagement workspaces with narrow host/domain scope and time-bounded authorization.
- Prefer lab validation for relay, coercion, ADCS request, PKINIT, DPAPI, and live LDAP/RPC workflows.
- Protect exports, JSONL capture files, PFX/private keys, and workspace directories with OS ACLs.
- Rotate credentials after any suspected exposure.
- Review generated SBOMs and third-party notices before redistribution.

## 8. Verification status

Implemented and verified locally:

- Pure-Go `CGO_ENABLED=0` build, vet, full default test suite, shuffled test suite, module verification (`go mod verify`/`go mod tidy -diff -go=1.25.0`), and race tests for core, CLI, oprun, relayops, emulate packages, SMB, naming, and capture adapters.
- Import-boundary, investigator read-only linkage, no-direct-dial, IBM i exclusion, and release-script SPDX/license invariants are exercised by tests.
- Read-only investigator dependency graphs verified with `go list -deps` after the adapter read/write split.
- Policy denial/dry-run/audit-chain tests across operate tools, including mandatory pre-execution audit records, pinned endpoints, panic recovery, and audit lock concurrency.
- Offline fixture/vector tests, synthetic ACL/ADCS/DPAPI/capture/vault/workspace tests, and CLI workflow tests (including global flags, YAML reports, `--fail-on`, and credential sources).
- All 14 built binaries pass global-flag smoke checks; release script packaging/bundle composition is covered by script tests and CI/release workflow; actual signed artifacts require maintainer signing credentials.

Not claimed as locally live-validated:

- Real AD/KDC/CA/SMB endpoints, relay/coercion/ADCS/PKINIT target flows, and platform-specific signing. These remain lab/release-environment validation activities, not unimplemented code paths.

Known remaining hardening/backlog items include the verified-LDAPS/StartTLS hostname-dial residual, redirect/referral scope revalidation, externally anchored signed checkpoints (Post-1.0), SARIF 2.1.0 (Post-1.0), fully incremental PCAP/PCAPNG streaming with `capscope` event-sink migration/CLI limit flags/`if_tsresol` (Post-1.0), deeper live AD/ADCS producer fields, activity-detection producers (ACT-004/005), `netenum` entity persistence, vendored ESE robustness, open SDK/feature expansions, and the release workflow publish/signing gate. Third-pass review, Pre-Test Batch A, and Pre-Test Batch B hardening (including global CLI/vault/YAML wiring, vault v2, capture decoder/activity-rule accuracy, and relay/audit/Hashcat-export controls) are complete and validated offline.
