# ADIOE — Architecture & Implementation Plan

| | |
|---|---|
| **Product / repository** | **AD-IOE** (`AD-IOE`) |
| **Suite acronym** | **ADIOE** — AD **I**nvestigate · **O**perate · **E**mulate |
| **Positioning** | Modular suite of CLI tools for Windows / Active Directory investigation, authorized operations, and adversary emulation |
| **Engine** | [Manticore](https://github.com/TheManticoreProject/Manticore) (Go, MIT) — pinned dependency, vendored copy at `third_party/manticore/` |
| **Status** | **v1.0 implemented**: all 14 binaries, full rule catalog, capture/decoy/relay/scenario tooling, release engineering, and the security, policy, and audit hardening recorded in the decision log (D-001–D-034). Live lab validation and release signing remain environment activities. Post-1.0 backlog: SARIF 2.1.0, external signed checkpoints, fully incremental PCAP/PCAPNG streaming, verified-TLS upstream pinning, open SDK/feature expansions (LLMNR IPv6/TCP, SMB fingerprint/DCE v4, SMB3/DFS/re-auth, DRSUAPI/NGC/supplemental credentials, NBNS/NodeStatus/registry ACLs, ms-nrpc topology), and the release publishing/signing gate. See [`SECURITY.md`](SECURITY.md) for the threat model and current limitations. |
| **Date** | 2027-01-01 |

Companion documents: [`README.md`](../README.md) · [`SECURITY.md`](SECURITY.md) · [`USER-GUIDE.md`](USER-GUIDE.md) · [`COOKBOOK.md`](COOKBOOK.md)

---

## 1. Overview

AD-IOE is a **tool pack** for working with Active Directory and Windows environments across the whole lifecycle of a security engagement:

- **Investigate (I)** — offline evidence parsing, live read-only directory snapshots, read-only remote enumeration, capture analysis, baselines, diffs, findings and reports.
- **Operate (O)** — authorized adversary operations against AD and Windows hosts: Kerberos tradecraft, AD abuse, ADCS, host operations, name-resolution poisoning and relay.
- **Emulate (E)** — decoys / deception sensors and adversary-emulation scenario runs for detection validation.

Every tool is built on the same three shared pillars:

1. **One workspace format** (`<name>.adioe/`) — evidence manifest, normalized store, audit log, findings, reports.
2. **One environment model** — accounts, computers, groups, ACLs, delegations, key credentials, shares, services, tasks, tickets, artifacts; used for both *finding risk* and *planning/recording operations*.
3. **One policy & capability model** — every command declares whether it is read-only, mutating, or destructive; the policy gate enforces profile, scope and authorization before anything runs.

### Naming rules

- The **product/repository** is **AD-IOE** — the "AD" is part of the product name so the audience immediately knows the domain.
- The **suite/tool pack acronym** is **ADIOE** (AD Investigate, Operate, Emulate).
- Binaries use the `adioe-` prefix (see §4). Workspaces use the `.adioe/` suffix.
- "Emulate" means **adversary emulation, decoys and detection validation** — not protocol emulation.

### Explicit exclusions

- **IBM i / AS/400 is out of scope entirely**: `ibmi/`, `network/ibmi/`, and IBM i-only encoding (`encoding/ebcdic`, `cp037`, `cp500`) are excluded. No adapters, binaries, or docs cover them.
- Manticore's empty placeholders are not features (`network/netbios/nbf`, empty `smb_v21/v30/v302/v311` directories).
- Not in v1: cloud/Entra ID, GUI, multi-user server/daemon, non-Windows protocols.
- `ncacn_http` (RPC over HTTP) does not exist in Manticore; ADCS web enrollment / HTTP relay is backlog unless implemented by ADIOE (see §13).

---

## 2. Design principles

1. **Manticore does the bytes; ADIOE does the meaning.** All format parsing, protocol mechanics and crypto come from Manticore. ADIOE adds interpretation, workflow, rules, provenance, policy and reporting.
2. **Hard adapter boundary.** Only `internal/adapters/...` imports Manticore or its companion `winacl`. Manticore types never leak into `internal/core` or `internal/packs`.
3. **Split tools at the mutation boundary.** Read-only capabilities live in separate binaries from mutating ones (`netenum` vs `winops`, `ticketkit` vs `kerbops`). The investigator bundle is read-only by construction — no offensive code paths are linked in.
4. **One workspace / one model / one report schema** for every tool. Any tool can read a workspace another tool wrote.
5. **Evidence is provable; actions are auditable.** Every ingested artifact is hashed and referenced; every finding points to evidence; every operator action goes into a hash-chained audit log.
6. **Secrets are opt-in and redacted by default.** Findings and reports never print secret material; exports are explicit, logged, and protected.
7. **Capability metadata drives safety.** A command cannot bypass the policy gate; scope is checked on resolved targets, not just hostnames.
8. **Pure Go, CGO-free, local-first.** Cross-compiles to static binaries for Windows, Linux and macOS; no daemon, no database server.

---

## 3. Tool suite & release bundles

Thirteen capability binaries plus one shared workspace utility, grouped into three pillars and a shared utility group:

| Pillar | Binary | Purpose | Mutation class |
|---|---|---|---|
| **Investigate** | `adioe-adforensics` | Offline AD/local secret & exposure analysis (`ntds.dit`, `SYSTEM`, `SAM`, `SECURITY`, DPAPI, KeyCredentialLink) | read-only (writes only workspace/exports) |
| **Investigate** | `adioe-reghive` | Registry hive / `.reg` workbench: browse, persistence triage, deleted recovery, log replay, diff, offline edit-to-copy | read-only by default; offline edit explicitly to a new file |
| **Investigate** | `adioe-adsnap` | Live AD snapshot via LDAP/Kerberos, AD audit (ACL, delegation, RBCD, KeyCredentialLink, gMSA, ADCS posture, replication metadata), baseline diff | read-only network |
| **Investigate** | `adioe-netenum` | Read-only remote host enumeration over SMB + RPC (shares, sessions, services, tasks, registry reads, event logs, LSA, printers, RPC endpoint dump, SMB posture/fingerprint) | read-only network |
| **Investigate** | `adioe-capscope` | PCAP/capture ingestion and analysis: SMB/RPC/Kerberos/NTLM/LLMNR/NBNS events, timelines, activity findings | read-only |
| **Utility** | `adioe-ticketkit` | Ticket/cache/keytab inspect & convert, hash helpers, GPP decrypt, error-code decode | offline utility, no network |
| **Utility** | `adioe-workspace` | Workspace init, info, verify (manifest + audit chain), combined report | workspace-only |
| **Operate** | `adioe-kerbops` | Active Kerberos operations: TGT/TGS, roast, S4U, U2U, FAST, PKINIT, forge, UnPAC, renew/validate | mutating/network (policy-gated) |
| **Operate** | `adioe-adops` | AD abuse: DCSync, RBCD, Shadow Credentials, targeted Kerberoast, gMSA read, ACL ops, DPAPI backup key, full-NC replication | mutating/network |
| **Operate** | `adioe-adcsops` | ADCS enum + ESC checks, certificate request (`ICertPassage`), PFX → PKINIT → TGT → UnPAC chain | mutating/network |
| **Operate** | `adioe-winops` | Authorized host operations: remote exec (SCMR/TSCH), services/tasks/registry/SMB file writes, coercion, event-log clear, generic RPC invoke, server-admin RPC wrappers | mutating / destructive |
| **Operate** | `adioe-relayops` | LLMNR/NBNS poisoning, NTLM capture listeners, SMB/RPC relay engine | mutating/network (high risk) |
| **Emulate** | `adioe-decoy` | SMB1/2/3 + RPC + LLMNR/NBNS decoy sensor with NTLM capture and JSONL/workspace events | listener (local network service) |
| **Emulate** | `adioe-scenarios` | Scripted adversary scenarios executed through operate capabilities for telemetry/detection validation | follows invoked capabilities |

Optional thin launcher `adioe` may dispatch `adioe <pillar> <tool> [args]`; the separate binaries remain the real units.

### Release bundles

| Bundle | Contents | Intended host |
|---|---|---|
| `ADIOE-Investigate` | `adforensics`, `reghive`, `adsnap`, `netenum`, `capscope`, `ticketkit`, `workspace` | IR workstations, evidence servers; read-only by construction |
| `ADIOE-Operate` | `kerbops`, `adops`, `adcsops`, `winops`, `relayops`, `ticketkit`, `workspace` | Operator-controlled hosts only |
| `ADIOE-Emulate` | `decoy`, `scenarios`, `ticketkit`, `workspace` | Lab / detection-engineering hosts |
| `ADIOE-Suite` | All binaries | Labs, training, authorized engagements where policies allow |

Rationale: a single binary containing ticket forging, secrets dumping, Shadow Credentials and relay listeners is flagged by AV/EDR and becomes a liability on IR workstations. Binaries are the unit of separation, so no build tags are required to keep investigator tools clean.

---

## 4. Common CLI conventions

### 4.1 Global flags

| Flag | Meaning |
|---|---|
| `-w, --workspace <dir>` | Workspace directory (`<name>.adioe/`) |
| `--json` / `--format json,yaml,md,html,csv` | Output format |
| `-o, --output <path>` | Output file/directory |
| `--debug`, `--quiet`, `--no-color` | Diagnostics (accepted globally by every binary; quiet suppresses non-error status, debug emits diagnostic lines, no ANSI color is emitted) |
| `--authorized` | Required for every `operate` capability (in addition to an authorized engagement workspace) |
| `--confirm` | Required for `destructive` capabilities |
| `--save-secrets` | Persist explicitly exported secrets in the encrypted workspace vault (off by default; hidden `x/term.ReadPassword` passphrase prompt; merges `vault.bin` v2) |
| `--fail-on <severity>` | Exit 10 if findings at/above severity exist; wired to findings-producing report/triage/audit/snapshot/ingest commands in `adforensics`, `reghive`, `adsnap`, `capscope`, and `workspace report` (for CI/cron use) |

Report formats are Markdown, HTML, JSON, YAML (`yaml`/`yml`), and CSV; SARIF 2.1.0 remains Post-1.0. Global flags are extracted consistently by every binary without colliding with command-specific flags (for example `kerbops --format hashcat|john`).

### 4.2 Shared authentication flags

| Flag | Meaning |
|---|---|
| `-u, --user`, `-p, --password`, `-d, --domain` | Basic credentials (`-p` exists for compatibility; prefer the sources below) |
| `--password-env NAME`, `--password-stdin`, `--password-prompt` | Password sources that keep secrets out of process listings: environment variable, stdin, or hidden `x/term.ReadPassword` prompt |
| `-H, --hashes LM:NT` | Pass-the-hash credentials (NT part used) |
| `--aes-key HEX` | Kerberos AES-128/256 key |
| `-k, --kerberos` | Use Kerberos (password/hash/AES/keytab/ccache/kirbi); falls back to `KRB5CCNAME` when no ticket source is given |
| `--ccache <file>` / `--kirbi <file>` / `--keytab <file>` | Ticket/key material |
| `--realm-kdc REALM=HOST` | Repeatable cross-realm KDC mapping; disables unpinned DNS SRV fallback for mapped realms |
| `--pkinit-cert`, `--pkinit-key`, `--pkinit-ca <PEM>`, `--pkinit-kdc-cert <PEM>`, `--insecure-pkinit` | Certificate-based Kerberos with explicit KDC trust anchors/pinning (`--insecure-pkinit` is an explicit lab-only opt-out) |
| `--dc <host>`, `--spn <spn>` | Domain controller / service principal override |
| `--ldaps`, `--starttls`, `--insecure` | LDAP transport options (`--insecure` explicit and warned) |

Credentials are never accepted as positional arguments (ticketkit secrets use `--stdin` or a hidden
terminal prompt), never written to logs/audit, and never stored unless `--save-secrets` is used.

### 4.3 Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Runtime error |
| 2 | Usage / argument error |
| 3 | Policy / authorization / scope denial |
| 4 | Verification failure (manifest hash or audit chain mismatch) |
| 10 | Findings threshold reached (`--fail-on`) |

---

## 5. Tool specifications

### 5.1 `adioe-adforensics` — offline AD & local secret analysis

Inputs: evidence directory or explicit paths. `triage` auto-discovery recognizes `ntds.dit`, `SYSTEM`, `SAM`, and `SECURITY`; explicit `--system/--sam/--security/--ntds` paths override discovery. Registry hives, `.reg` files, logs, ticket caches, and LDAP snapshots are handled by the dedicated tools.

| Command | Description |
|---|---|
| `triage [flags] <dir or files...>` | Auto-discover or take explicit hive paths, ingest, derive boot key, decrypt, run rules, write report; `-w/--workspace` persists snapshot/findings/audit; formats `md/html/json/yaml/csv`; `--fail-on` exits 10 |
| `bootkey <SYSTEM>` | Derive the 16-byte boot key from the SYSTEM hive (JD/Skew1/GBG/Data class data) |
| `sam [--system <SYSTEM>] [--bootkey <hex>] <SAM>` | Local SAM account hashes (LM/NT + history) |
| `lsa secrets [--system <SYSTEM>] [--bootkey <hex>] [--include-history] <SECURITY>` | LSA secrets and `DPAPI_SYSTEM` |
| `lsa cache` (`cache` alias) `[--system <SYSTEM>] [--bootkey <hex>] <SECURITY>` | Cached domain credentials (`SECURITY\Cache`) formatted as DCC2 hashes |
| `ntds dump` / `ntds attributes` | Accounts + hashes + UAC; extended attributes (SPNs, pwdLastSet, lastLogonTimestamp, sIDHistory, adminCount, UPN, full SID keys) via the ESE projection; panic recovery returns structured errors |
| `keycred list [--json] [-w <ws>] <snapshot-or-text-file>` | Parse msDS-KeyCredentialLink blobs; private material is rejected |
| `dpapi decrypt` | Offline DPAPI blob decryption given master key and password/SID, NT hash/SID, or RSA domain backup key |
| `audit`, `report` | Re-run rules over the latest offline snapshot / render workspace reports; `--fail-on` exits 10 |
| `export-secrets [flags] --out <file> <evidence-dir or files...>` | Explicit secretsdump-format export; atomic `0600`; audited and vault-mergeable with `-w` + `--save-secrets` |

`export-secrets` is the only command that writes plaintext secret lines to disk; reports and triage output never contain secret material.

### 5.2 `adioe-reghive` — registry forensics workbench

| Command | Description |
|---|---|
| `ls`, `get`, `dump`, `search` | Browse keys/values; JSON or `.reg`-style output; typed REG_* rendering; repeatable `--log <file>` replays transaction logs |
| `logs --log <file> [--out <hive>] <hive>` | Replay transaction logs and optionally save the recovered hive to a new file |
| `recover` | Deleted key/value recovery (`RecoverDeletedKeys` / `RecoverDeletedValues`) |
| `triage [-w <ws>] [--format md/html/json/yaml/csv] <hive>...` | Persistence rules over one or more hives (services, Run keys, IFEO, COM, Winlogon, WDigest, LSA, Defender exclusions, TaskCache…); persists snapshot/audit when `-w` is supplied; `--fail-on` exits 10 |
| `timeline` | Key last-write timestamps normalized into workspace timeline |
| `diff <hiveA> <hiveB>` | Structural diff (added/removed/changed keys and values) |
| `from-reg <file.reg>` | Parse `.reg` into workspace entities/findings |
| `to-reg` | Render a key subtree as `.reg` |
| `edit set/delete/create ... --out <copy>` | Offline create/delete/set on a **copy** saved to a new path (`--out`); never in place; output rejects aliasing input evidence |

### 5.3 `adioe-adsnap` — live AD snapshot & audit (read-only)

| Command | Description |
|---|---|
| `snapshot --dc <host> -w <ws>` | LDAP/Kerberos snapshot: users, groups, computers, trusts; flags `--include-acls`, `--include-keycred`, `--include-adcs`, `--include-replication`; optional `--read-gmsa` (sensitive read); ADCS assertions `--http-enrollment-ca <ca>` (repeatable), `--weak-cert-binding`, `--no-icpr-encryption`; `--fail-on` exits 10 |
| `audit` | Exposure rules (roastable accounts, delegation, DCSync rights, stale privileged accounts, gMSA exposure, KeyCredentialLink anomalies, ADCS findings); `--fail-on` exits 10; formats md/html/json/yaml/csv |
| `acl check <principal>` / `acl paths --from A --to B` | Effective-rights evaluation and attack-path analysis over the snapshot (ObjectType/property-GUID scoped, domain-NC DCSync context) |
| `keycred list [--account <name>]` | Inventory of WHfB keys per account/device |
| `adcs enumerate` / `adcs posture` | Templates, CAs, ESC findings; same ADCS assertion flags as snapshot |
| `replication` | DS_REPL metadata analysis (`dsrepl` blobs) |
| `diff [--json] [--save] <wsA> <wsB>` | Baseline diff (`wsA` baseline vs `wsB` current): new/changed admins, ACEs, key credentials, RBCD, links; `--save` persists baseline flags/findings into `wsB` |
| `report` | Render findings report; `--fail-on` exits 10 |

### 5.4 `adioe-netenum` — read-only remote enumeration

All commands are read-only on the target. Collection writes findings/entities into the workspace.

| Command | Manticore core |
|---|---|
| `smb info <host>` | SMB negotiate via `network/smb/client`, `fingerprint`; reports dialect, signing, SMB1, guest/anonymous posture, server identity |
| `smb shares`, `smb sessions`, `smb ls`, `smb stat`, `smb get` | `ms-srvs` + SMB client file reads (evidence collection; `--out` for `get`) |
| `rpc rpcdump <host>` | EPM (`e1af8308…` v3.0) + `interfaces/catalog` metadata labels |
| `rpc shares/sessions/termsessions/info` | `ms-srvs` / TermSrv session enumeration |
| `rpc services`, `rpc service` | `ms-scmr` (list/query only) |
| `rpc tasks` | ATSvc / `ITaskSchedulerService` interface functions |
| `rpc registry get/enum/export` | `ms-rrp` read paths (`export --out <file>`) |
| `rpc eventlog list/query` | `eventlog` (MS-EVEN) + `IEventService` (MS-EVEN6) read |
| `rpc lsa info/rights/trusts/lookup` | `lsarpc` read functions (MS-LSAD/LSAT/DSSP) |
| `rpc printers`, `rpc dns`, `rpc dhcp`, `rpc dfs`, `rpc vss` | Curated read wrappers over the respective interfaces |
| `rpc catalog [query]` | Offline lookup in `interfaces/catalog` |

Common flags: `-w/--workspace` (required, target must be in scope), `--port` (SMB default 445),
`--timeout` (default 5s), `--json`, and shared auth flags. Every live target is resolved and dialed
via the pinned approved endpoint; actual port is enforced against `Scope.Ports`.

### 5.5 `adioe-ticketkit` — shared ticket/credential utility (no network)

| Command | Description |
|---|---|
| `inspect [--json] <file>` | Decode ccache / kirbi / keytab: principals, tickets, SPNs, enctypes, flags, timestamps |
| `convert [--out <file>] <file.ccache or file.kirbi>` | TGT conversion between ccache and kirbi; `-w` enables vault writes under `--save-secrets` |
| `hash [--type nt/lm/dcc/dcc2] [--user <name>] [--rounds <n>] [--stdin]` | Compute/format NTLM/LM hashes and MSCache v1/v2 values; secret input uses stdin or a hidden terminal prompt, never positional args |
| `gpp decrypt [--stdin]` | Group Policy Preferences cpassword decryption (`crypto/gppp`); secret input uses stdin or a hidden terminal prompt |
| `decode [--table ntstatus/hresult/win32] [--json] <code>` | NTSTATUS / HRESULT / Win32 lookup (`windows/errors`) |
| `decode spn [--json] <service/host[:port]>` / `decode guid [--json] <uuid>` | SPN / GUID parsing utilities |

### 5.6 `adioe-workspace` — workspace management

`init [flags] <dir> --kind case|engagement --profile investigate|operate|lab` (engagement requires
`--authorized-by`, `--reference`, `--valid-from`, `--valid-until`, and scope), `info [--json]`,
`verify [--json]` (manifest hashes, audit chain, read-only SQLite integrity, foreign keys,
finding-evidence-to-manifest references, symlink/escaping-path rejection; exit 4 on tamper),
`report [--format md|html|json|yaml|csv]` (combined report across findings from all tools;
`--fail-on` exits 10).

### 5.7 `adioe-kerbops` — Kerberos operations (operate)

Commands: `gettgt`, `getst --spn`, `asreproast`, `kerberoast --spn`, `s4u2self --impersonate`, `s4u2proxy --impersonate --spn`, `u2u --target-user --target-tgt --out`, `forward [--address] --out`, `proxy --spn [--address] --out`, `forge golden/silver/diamond/sapphire --key --out`, `unpac`, `renew`, `validate`. Options: FAST (`--fast`, `--fast-armor-ccache`), `--postdate`, `--prefer-rc4`, `--no-pac`, hashcat/john output formats (`--format hashcat|john`, `network/kerberos/v5/attacks`), `--realm-kdc`, `KRB5CCNAME` fallback, PKINIT trust flags (`--pkinit-cert/--pkinit-key/--pkinit-ca/--pkinit-kdc-cert/--insecure-pkinit`), ccache/kirbi/keytab I/O, and `--save-secrets` vault writes. Every action is written to the workspace audit ledger through `oprun.ExecutePinned` with pinned endpoints.

### 5.8 `adioe-adops` — AD abuse operations (operate)

Commands: `dcsync` (single account via `--account`/`--dn`/`--upn`, or `--all --nc <DN>` via `ms-drsr` DCSync/DCSyncAll/ReplicateNC), `rbcd read/write/clear/exploit` (`clear` is destructive: `--confirm`), `shadowcred add/auth/list/remove` (`remove` requires `--identifier` or `--all` plus `--confirm`), `targeted-kerberoast` (Manticore `Session.TargetedKerberoast`, preserves pre-existing SPNs), `gmsa` (secret printed to stdout, optional `--save-secrets`), `acl grant/remove/exploit` (`remove` destructive; extended-right grants require `--extended-right <GUID>`), `backupkey` (MS-BKRP DPAPI backup key), `account local-admins/alias-members`, `export-secrets`. `--prefer-rc4` defaults false. Requires engagement workspace, scope, `--authorized`.

### 5.9 `adioe-adcsops` — ADCS operations (operate)

`enum`/`posture` (templates/CAs/ESC checks; `--http-enrollment-ca`, `--weak-cert-binding`, `--no-icpr-encryption` assertions), `request` (CSR subject `--cn` + `ms-icpr.Request` over `\cert`; template names validated; web enrollment is backlog), `pkinit` (PEM `--cert/--key` or `--pfx`/`--pfx-password` → TGT; explicit KDC trust via `--pkinit-ca`/`--pkinit-kdc-cert` or lab-only `--insecure-pkinit`), `chain` (request → PKINIT → TGT → UnPAC → NT hash). Uses `network/ldap/certificates.go`, `ms-icpr`, `windows/cng/bcrypt`, PKINIT and UnPAC.

### 5.10 `adioe-winops` — host operations (operate)

`exec` (`--method scmr` → `ms-scmr.CreateAndRun` with `--cleanup` default true; `--method tsch` → `ms-tsch.RegisterRunDelete`), `service create/start/stop/delete`, `task register/run/delete`, `reg set/create/delete`, `file put/rm/mv/mkdir`, `coerce --method efsr|spoolss --path <UNC>` (callback UNC endpoint validated/pinned), `eventlog clear` (destructive), `rpc call` (generic invocation by UUID/version/opnum/stub via `--transport smb --pipe <pipe>` or `--transport tcp --port <p>` over `ncacn_ip_tcp`, expert-only, destructive), `admin dns|dhcp|termsrv|printers|eventlog` read wrappers, `admin catalog` offline interface lookup, and `admin rpc` (destructive named-pipe raw invocation; opnum bounds checked). Delete/rm/clear/raw-RPC operations are destructive and require `--confirm`. All host commands require scope + `--authorized` and dial pinned endpoints.

### 5.11 `adioe-relayops` — poisoning & relay (operate, high risk)

- `poison` — LLMNR (`--llmnr-addr` local IPv4 bind/interface + `--llmnr-ip` spoof IP) and NBNS (`--nbns-addr` + `--nbns-ip`) listeners; explicit bind/spoof endpoints are required and `--name` allowlist entries are mandatory (non-empty) for both protocols. Mutating capability, policy-pinned endpoints, audited.
- `listen` — capture-only SMB2 server (`--listen`, `--name`, `--domain`, `--output <jsonl>`) using `crypto/spnego` capture acceptor; logs NTLM negotiate/authenticate pairs with challenges. Crackable Hashcat `5500`/`5600` lines are omitted unless `--export-hashes` is passed.
- `relay` — relay engine using SMB `SessionSetupNegotiateBlob`/`SessionSetupAuthenticateBlob` and DCE/RPC `BindRelayNegotiate`/`BindRelayAuthenticate` seams toward literal-IP `--target`; actions `shares`, `exec` (`--command`, configurable `--service-name`, default `AdioeRelay`, cleaned up by Manticore `CreateAndRun`), or `local-admins`; attempts deduplicated by `(domain,username,target)` unless `--no-dedup`; `--transport smb|rpc` (`rpc` requires `--uuid` and supports `--rpc-port`/`--major`/`--minor`/`--opnum`/`--stub`). `--export-hashes [--hashcat-output <file>]` writes Manticore-rendered lines to an atomic `0600` file (default `<workspace>/exports/relay-hashes.txt`). Relay is destructive and requires `--confirm`; listener/target endpoints and dynamic EPM ports are policy-pinned.

### 5.12 `adioe-decoy` — deception sensor (emulate)

`serve -w <workspace> --authorized --config <file> [--duration <d>] [--export-hashes] [--dry-run]` starts configured listeners: SMB1/SMB2 server (`smb_v10/server`, `smb_v20/server`) with memory FS and read-only decoy shares by default, IPC$ pipes (`rpcpipe`: srvsvc, wkssvc) and optional fake RPC services (`rpcserver`), LLMNR/NBNS listeners (explicit bind addresses and non-empty name allowlists required), NTLM capture handlers (`crypto/spnego.AcceptContext` capture-only) — all events to JSONL and/or workspace timeline. Secret handling: `--export-hashes` is required before crackable Hashcat `5500`/`5600` lines are emitted (default off); audit `started` is committed before listeners start and finalization failure is fail-closed; `--duration 0` waits for SIGINT/SIGTERM. `config validate` checks a YAML config.

### 5.13 `adioe-scenarios` — adversary emulation runner (emulate, Phase 3)

`list [--json]`, `run <scenario.yaml> -w <workspace> --authorized [--dry-run] [--confirm]` (calls registered operate capabilities via the shared capability registry, sequence/assert/cleanup steps; requires engagement workspace + `--authorized`), `report -w <workspace> [--json]`. Cleanup runs only for executed steps (including on failure); destructive YAML steps (`confirm: true`) execute only when flag-only CLI `--confirm` is also passed; reserved YAML arg keys (`w`, `workspace`, `authorized`, `confirm`, `dry-run`) are rejected. Used to generate telemetry for detection validation.

### 5.14 `adioe-capscope` — capture analysis (investigate, Phase 3)

`pcap ingest <file> -w <workspace> [--json]`, `sessions`, `events`, `timeline`, `find [--protocol] [--type] [--contains]`, `report [--format md/html/json/yaml/csv] [-o <file>]`. Uses Manticore decoders for SMB2 headers, DCE/RPC PDUs and per-stream context maps, Kerberos AS/TGS requests/replies and UDP/88/464, SPNEGO/NTLM identity metadata, LLMNR/NBNS response answers; adds its own bounded PCAP/PCAPNG reader (classic PCAP, PCAPNG, 32-bit link types including SLL2), interval-based TCP reassembly with modular sequence wraparound, sessionization, and ACT-001–009. Ingestion enforces packet/flow/stream/event/total-input/global-reassembled-byte budgets (default 128 MiB) fail-closed. `--fail-on` exits 10 on ingest and report.

---

## 6. Code architecture

### 6.1 Layers and dependency rules

```
cmd/adioe-*                 thin mains → packs
        │
internal/packs/             investigate | operate | emulate | utility
  investigate/{adforensics,reghive,adsnap,netenum,capscope}
  operate/{kerbops,adops,adcsops,winops,relayops}
  emulate/{decoy,scenarios}
  utility/{ticketkit,workspace}
        │  declares capabilities + uses core services
internal/core/              model · workspace · policy · vault · rules · report · pipeline
        │
internal/adapters/          ONLY packages importing Manticore + winacl
        │
third_party/manticore       upstream Manticore (MIT), read-only pinned copy
```

Allowed imports:

| From | May import |
|---|---|
| `cmd/*` | `internal/packs/*`, `internal/cli` |
| `internal/packs/*` | `internal/core/*`, `internal/adapters/*`, `internal/cli`; `scenarios` may call `operate` capability registry |
| `internal/adapters/*` | `internal/core/model`, Manticore packages, `winacl`, third-party libs |
| `internal/core/*` | Go stdlib and small third-party libs (SQLite driver, x/crypto); **never** adapters, packs, or Manticore |

Forbidden everywhere: importing `third_party/manticore` outside `internal/adapters`; modifying Manticore; cross-imports between packs (except `scenarios` → `operate` registry).

### 6.2 Repository layout (current, simplified)

```
AD-IOE/
  README.md
  docs/ARCHITECTURE.md
  docs/decisions/                 # optional ADRs later
  go.mod / go.sum
  cmd/
    adioe-adforensics/main.go
    adioe-reghive/main.go
    adioe-adsnap/main.go
    adioe-netenum/main.go
    adioe-capscope/main.go
    adioe-ticketkit/main.go
    adioe-workspace/main.go
    adioe-kerbops/main.go
    adioe-adops/main.go
    adioe-adcsops/main.go
    adioe-winops/main.go
    adioe-relayops/main.go
    adioe-decoy/main.go
    adioe-scenarios/main.go
    # optional adioe launcher remains Post-1.0
  internal/
    cli/                          # shared flags, auth flags, output, exit codes
    core/
      model/                      # entities, findings, evidence refs, relations
      workspace/                  # workspace dir, manifest, audit chain, SQLite store, migrations
      policy/                     # capability manifest, profiles, scope, confirmations
      vault/                      # secret handling, redaction, encrypted vault
      rules/                      # rule engine + packs (exposure, persistence, adcs, activity)
      report/                     # md / html / json / csv renderers, templates
      pipeline/                   # ingest → analyze → report orchestration helpers
    adapters/
      offline/                    # ntds, bootkey, samlsa, hive, reg, keycred, gmsa, dsrepl, dpapi
      acl/                        # winacl wrapper: SD/ACL/SID → model
      directory/                  # LDAP snapshot, ACL queries, gMSA, ADCS enumeration
      kerberos/                   # Kerberos operations (roast/forge/S4U/UnPAC) + ticket/PKINIT helpers
        auth/                     # read-only client auth setup: ClientOptions, BuildClient, KDC resolver, PKINIT trust
      smb/                        # SMB client/server wrappers, fingerprint, file collection
      rpc/                        # binder/transport helpers, ms-protocols, catalog, generic invoke
      naming/                     # LLMNR, NBNS, NBT, NBDGM wrappers
      capture/                    # PCAP reader + reassembly + protocol event extraction
      winutil/                    # errors, guid, spn, ip/dns, encodings, file info
    packs/
      investigate/…
      operate/…
      emulate/…
      utility/…
  scenario-lib/                   # built-in scenario YAML
  testdata/                       # fixtures for tests (synthetic + small real samples)
  third_party/manticore/          # upstream copy (read-only; do not edit)
  scripts/                        # reproducible release/SBOM packaging script
  assets/                         # theme-aware SVG logos and mark
  THIRD_PARTY_NOTICES.md          # upstream license notices
```

### 6.3 Go module and dependencies

- Module: `github.com/Ganron007/AD-IOE` (canonical repository path).
- `go 1.25.0` (matches Manticore).
- Manticore integration: `require github.com/TheManticoreProject/Manticore v0.0.0` + `replace github.com/TheManticoreProject/Manticore => ./third_party/manticore`.
- Existing Manticore deps available as needed: `github.com/TheManticoreProject/winacl`, `golang.org/x/crypto`, `golang.org/x/text`, `github.com/go-asn1-ber/asn1-ber`, `github.com/go-ldap/ldap/v3`, `golang.org/x/term`, etc.
- New deps (ADIOE): `modernc.org/sqlite` (pure-Go SQLite, CGO-free), `gopkg.in/yaml.v3` (decoy/scenario config), and `software.sslmate.com/src/go-pkcs12` (PFX/PKINIT). Capture reading uses a custom stdlib PCAP/PCAPNG implementation (D-018). Everything else is stdlib + `golang.org/x/crypto` (Argon2id/PBKDF2).
- All builds with `CGO_ENABLED=0`.

---

## 7. Workspace, evidence and data model

### 7.1 Workspace container

Directory suffix: `.adioe/` (e.g., `case01.adioe/`, `eng01.adioe/`).

```
<name>.adioe/
  workspace.json      # metadata, kind, profile, scope, authorization reference
  manifest.jsonl      # every ingested artifact: id, kind, sha256, size, source, stored path, timestamp
  audit.jsonl         # append-only hash-chained audit log (all collection + all actions)
  workspace.db        # SQLite: entities, relations, findings, evidence refs, snapshots, actions, events
  raw/                # optional copies of raw artifacts (or references if not copied)
  reports/            # generated md/html/json/csv reports
  exports/            # explicit secret exports (0600) — never written implicitly
  vault.bin           # optional encrypted secret vault (only with --save-secrets)
```

On POSIX platforms the workspace root is created/tightened to `0700`, workspace/manifest/audit
files and sensitive exports are `0600` (via atomic temp-file helpers where applicable), and
Windows relies on NTFS ACLs. `workspace.json` (schema v1 sketch):

```json
{
  "schema_version": 1,
  "workspace_id": "uuid",
  "name": "case01",
  "kind": "case",
  "profile": "investigate",
  "created_at": "2026-12-20T12:00:00Z",
  "created_by": "analyst",
  "tool_version": "0.1.0",
  "scope": {
    "domains": [],
    "hosts": [],
    "exclude_hosts": [],
    "ports": []
  },
  "authorization": null,
  "labels": {}
}
```

- `kind: case` for evidence/investigation workspaces; `kind: engagement` for operator workspaces.
- `kind: engagement` requires non-empty `authorization` (`authorized_by`, `reference`, `valid_from`, `valid_until`) and `scope`.
- Workspace-level settings (opt-in secrets policy, report branding/metadata) can live under `labels` or a `settings` block added via schema migration.

### 7.2 Manifest & audit chain

`manifest.jsonl` record: `{artifact_id, kind, source, original_path, stored_path, sha256, size, ingested_at, collected_by, tool, tool_version, meta}`.

`audit.jsonl` record: `{seq, ts, actor, workspace_id, capability_id, profile, mutation, targets, pinned_endpoints, args_redacted, authorization_ref, result, duration_ms, artifacts, prev_hash, hash}`. `pinned_endpoints` records the actual resolved `Addr:Port` endpoints used by `oprun.ExecutePinned`; `result="panic"` is recorded when a callback panics (recovered and returned as exit 1). `hash = SHA-256(canonical JSON of record without hash)`, and `prev_hash` is the previous record's `hash` (genesis = 64 zeros). Appends use OS advisory file locks (`flock`/`LockFileEx`) and extend the chain from the validated tail record in O(1) time (with mismatch recovery/validation). SQLite runs in WAL mode; artifact ingestion streams each file once into a `0600` temp file with full-SHA-256 content-addressed dedup; manifest paths reject symlinks/escapes. `adioe-workspace verify` re-hashes all manifest entries, recomputes the audit chain, opens SQLite read-only for `integrity_check`, runs `PRAGMA foreign_key_check`, and cross-checks every `finding_evidence.artifact_id` against the manifest; any mismatch exits 4. Audit suffix truncation and semantically valid database rewrites still require an external signed checkpoint (Post-1.0 deferred).

### 7.3 Entity model (SQLite)

Core entity types and key fields (stored in `entities` with `type`, stable `key`, `name`, JSON `data`, provenance `evidence_refs`, `first_seen`, `last_seen`, `snapshot_id`):

| Entity | Stable key | Representative fields |
|---|---|---|
| `account` | SID (or DN) | sAMAccountName, UPN, DN, RID, domain, UAC flags, SPNs, pwdLastSet, lastLogonTimestamp, adminCount, sIDHistory, delegation flags, gMSA flag, hash refs, source refs |
| `computer` | SID / DN | dNSHostName, OS, OS version, SPNs, delegation, key credentials, shares/services/tasks refs |
| `group` | SID | DN, scope, members (SIDs), adminCount |
| `domain` / `trust` | DN / trust pair | SID, DNS name, functional levels, trusts, DC list, DNS servers |
| `ace` / `access_right` | hash of (object, trustee, mask/guid, type) | trustee SID, object DN, mask, extended right GUID, ACE type, inheritance |
| `delegation` | hash of (source, target, kind) | unconstrained / constrained / RBCD, target SPNs, protocol transition flag |
| `key_credential` | owner + key identifier | keyID, key material fingerprint, usage, source, deviceID, created, lastLogon, attestation |
| `gmsa` | account SID | readable-by SIDs, managed password blob metadata |
| `certificate_template` / `ca` | DN / name | ESC flags, EKUs, enrollment rights, schema version, CA security |
| `share` | host + name | type, comment, path/permissions (when collected) |
| `service` | host + name | display name, image path, start type, account |
| `scheduled_task` | host + path | author, triggers, actions, principal |
| `registry_key` / `registry_value` | host/hive + path (+ name) | type, data, last-write time, deleted flag |
| `persistence_item` | host + category + locator | category, suspicious attributes, evidence ref |
| `ticket` / `credential_material` | content hash | principal, realm, SPN, enctype, flags, timestamps, hash type (secrets stored only as vault refs) |
| `finding` | rule_id + subject | severity, confidence, ATT&CK, details, evidence refs, remediation |
| `timeline_event` | artifact + offset | timestamp, source, entity, summary, evidence ref |
| `action` | seq | capability id, targets, params (redacted), result, authorization ref, timestamps |
| `artifact` | sha256 / id | manifest data |

`relations`: `memberOf`, `owns`, `hasRightOn`, `trusts`, `delegatedTo`, `hasKeyCredential`, `hasSPN`, `hosts`, `runsOn`, `derivedFrom`, etc. Relations power both audit rules and, later, attack-path queries.

Evidence references (`evidence_refs`): `{artifact_id, locator}` where locator identifies the exact position in the artifact (registry path/value, ESE table+row key, LDAP DN+attribute, capture file offset/frame, hive cell offset, report line). Every entity and finding carries evidence refs; a finding without evidence is invalid.

### 7.4 Snapshots & diffs

- Every ingest/collection run creates a `snapshot` row (`kind`: offline / ldap / host / capture; `taken_at`; artifact ids).
- Entities link to the snapshot(s) they were observed in (`snapshot_members`).
- `diff` compares two snapshots/workspaces by stable keys and emits: added/removed/changed entities and relations, plus findings marked `new` / `resolved` / `changed`.
- Baseline diff is a first-class rule input (e.g., new dangerous ACE, new KeyCredentialLink, new admin).

### 7.5 Findings

```json
{
  "rule_id": "AD-EXP-001",
  "title": "Kerberoastable user account",
  "severity": "high",
  "confidence": "high",
  "attack_technique": "T1558.003",
  "entities": [{"type": "account", "key": "S-1-5-21-..."}],
  "evidence_refs": [{"artifact_id": "...", "locator": "..."}],
  "details": {"spn": ["MSSQLSvc/..."], "source": "..."},
  "remediation": "...",
  "created_at": "..."
}
```

Secrets never appear in `details`; they are replaced by a `SecretRef` (vault key or "available via `adioe-... export-secrets`").

---

## 8. Capability & policy model

### 8.1 Capability manifest

Every command registers a `Capability` descriptor in code:

```go
type Capability struct {
    ID            string   // e.g. "operate.adops.dcsync"
    Tool          string   // "adioe-adops"
    Pillar        string   // investigate | operate | emulate | utility
    Summary       string
    Mutation      string   // "read" | "write" | "destructive"
    TargetKinds   []string // offline, smb, rpc, ldap, kdc, naming, capture, sensor
    RequiresAuth  []string // password, nt_hash, aes_key, kerberos, ccache, kirbi, keytab, pkinit, none
    RequiresScope bool     // must resolve every target inside workspace scope
    RequiresEngagement bool // operate capabilities
    Destructive   bool     // needs --confirm in addition
    Secrets       bool     // reads or emits secret material
    Risk          string   // low | medium | high | critical
    Produces      []string // entity, finding, artifact, action, external_effect
}
```

The policy gate (`internal/core/policy`) wraps every invocation:

1. **Profile check** — `investigate` allows only `read` capabilities (and workspace writes). `operate` requires workspace `kind=engagement`, valid `authorization`, non-empty scope, and `--authorized`. `lab` relaxes scope rules for local fixtures but still requires explicit `--authorized` for mutating capabilities.
2. **Scope check** — `Gate.Authorize` resolves every A/AAAA record, checks every resolved address against exclusions and the scope, enforces `Scope.Ports`, and returns pinned endpoints. `netenum`, `winops`, `adops`, `kerbops`, `adcsops`, relay/poison/decoy listeners, and `adsnap` plain/Kerberos LDAP use pinned endpoints; coercion callback UNC paths are validated endpoints. When Kerberos (`-k`) is enabled in `adsnap`, `netenum`, `adops`, `adcsops`, or `winops`, port-88 endpoints for the logical home KDC (`--dc` or target fallback) and any `--realm-kdc` hosts are included in the policy request; approved pinned KDC IPs populate adapter `KDC`/`RealmKDCs` fields while `Host`/`ServerName`/`SPN` retain the logical hostname. Verified LDAPS/StartTLS validates resolved addresses at authorization time but dials the logical hostname because Manticore derives TLS `ServerName` from the dial host; DNS rebinding remains a documented residual until upstream Manticore support or a CBT-preserving pinned TLS dialer is available. Redirects/referrals remain tracked limitations. Offline capabilities need no scope; `--dry-run` uses a lexical preview with no DNS or target I/O.
3. **Confirmation check** — `destructive` capabilities require flag-only `--confirm`; no TTY prompt is used.
4. **Audit** — record is written before execution (started) and finalized after (result/artifacts). Failure to write audit aborts execution.

### 8.2 Secret handling

- Credentials and secrets stay in memory by default; no automatic persistence.
- `--save-secrets` stores them in `vault.bin` (format `ADIOEV2\n`), encrypted with AES-256-GCM using a key derived via Argon2id from a passphrase prompted interactively with `golang.org/x/term.ReadPassword` (never a plain command-line flag). The v2 header stores Argon2id `time`, `memKiB`, and `threads` in the AAD-authenticated header (bounded before derivation); `ADIOEV1\n` envelopes remain decrypt-compatible; writes are atomic `0600` via `internal/core/fsutil` and derived keys are zeroed. Wired into explicit secret outputs (`adforensics`/`adops` exports, `adops dcsync`/`gmsa`, `kerbops` ticket/roast outputs, `adcsops` cert/key/PKINIT outputs, `ticketkit` hash/convert/gpp with `-w`).
- Credentials can be supplied via `--password-env NAME`, `--password-stdin`, or `--password-prompt` (hidden `x/term.ReadPassword`), keeping them out of process arguments; ticketkit secrets likewise require `--stdin` or a hidden prompt and positional secrets are rejected. `x/term.ReadPassword` is never used for destructive `--confirm` prompts.
- Reports redact secret material; `Secrets` capabilities mark data as `SecretRef` rather than raw values.
- Explicit secret export commands (`export-secrets`, `hash`/`gpp` outputs, ticket dumps) require explicit invocation/output paths (`-o`/`--out`), are recorded in the audit log with redacted arguments (metadata only), and write files with `0600` permissions using the shared atomic helpers where applicable.
- Decoy/listener NTLM capture emits crackable Hashcat `5500`/`5600` lines only with explicit `--export-hashes` (default off; metadata/challenge only). `relayops relay --export-hashes` writes Manticore-rendered lines (`Credential.Hashcat()`) to an atomic `0600` file (default `<workspace>/exports/relay-hashes.txt`, override `--hashcat-output`).
- Audit log and manifest never contain secrets; command lines recorded with secret flags redacted, boolean switches preserved, and positional ticketkit secrets masked.

---

## 9. Analysis engine & initial rule packs

Rules are Go types implementing a common interface, with metadata (ID, title, severity, confidence, ATT&CK, inputs required). Each rule ships positive/negative fixtures. IDs are stable; rule catalogs are documented here and in generated `adioe-... rules list` output.

### 9.1 Exposure (AD + Kerberos + host) — Phase 1/2

| Rule ID | Check | Severity | ATT&CK |
|---|---|---|---|
| AD-EXP-001 | Kerberoastable user account (SPN on enabled user, not krbtgt/machine) | High | T1558.003 |
| AD-EXP-002 | AS-REP roastable account (DONT_REQUIRE_PREAUTH) | High | T1558.004 |
| AD-EXP-003 | Duplicate NT/LM hash across accounts or empty-password hash | Medium | — |
| AD-EXP-004 | Stale / never-expiring privileged account (configurable thresholds) | Medium | — |
| AD-EXP-005 | krbtgt password age above threshold (configurable) | Medium | T1558.001 context |
| AD-EXP-006 | Unconstrained delegation (TrustedForDelegation) | High | — |
| AD-EXP-007 | Constrained delegation with protocol transition | Medium | — |
| AD-EXP-008 | Existing RBCD configuration on an object | Medium | — |
| AD-EXP-009 | DCSync rights held by non-privileged principals (DS-Replication-Get-Changes[-All]) | High | T1003.006 |
| AD-EXP-010 | AdminSDHolder / privileged group anomalies (adminCount mismatch, nested/stale members) | Medium | — |
| AD-EXP-011 | Readable gMSA password (msDS-ManagedPassword readable by principal) | High | — |
| AD-EXP-012 | sIDHistory present on principals | Medium | — |
| AD-EXP-013 | ms-DS-MachineAccountQuota > 0 | Medium | — |
| AD-EXP-014 | Password age above threshold for non-machine accounts | Low/Medium | — |
| AD-EXP-015 | Trust hygiene: inbound/bidirectional external or forest trust without quarantine (SID filtering) | Medium | T1134.005 |
| AD-EXP-016 | LAPS not deployed or LAPS password attribute readable | Low | T1555 |

### 9.2 Persistence — registry & AD — Phase 1/2

| Rule ID | Check | Severity | ATT&CK |
|---|---|---|---|
| REG-PER-001 | Run/RunOnce values (inventory + suspicious user-writable paths) | Medium | T1547.001 |
| REG-PER-002 | Non-standard service ImagePath / suspicious paths | Medium | T1543.003 |
| REG-PER-003 | IFEO Debugger set | High | T1546.012 |
| REG-PER-004 | AppInit_DLLs non-empty | High | T1546.010 |
| REG-PER-005 | Winlogon Shell/Userinit modified | High | T1547.004 |
| REG-PER-006 | WDigest UseLogonCredential = 1 | Medium | T1112 |
| REG-PER-007 | Non-standard Security Support Provider / LSA packages | High | T1547.005 |
| REG-PER-008 | Defender exclusions configured | Medium | T1562.001 |
| REG-PER-009 | TaskCache scheduled task inventory anomalies | Medium | T1053.005 |
| REG-PER-010 | COM CLSID hijack candidates | Medium | T1546.015 |
| REG-REC-001 | Recovered deleted key/value with persistence indicators | Medium | T1112 |
| AD-PER-001 | KeyCredentialLink inventory & anomalies (source/timestamps/no matching device) | High | T1098 |
| AD-PER-002 | AD ACL diff vs baseline: new dangerous ACE | High | — |
| AD-PER-003 | AdminSDHolder ACL non-default | High | — |
| AD-PER-004 | Trust / SIDHistory / RBCD changes vs baseline | High | — |

### 9.3 ADCS — Phase 2

| Rule ID | Check | Severity |
|---|---|---|
| ADCS-001 | ESC1 — template permits enrollee-supplied subject + client-auth; low-priv enrollment is checked when present; manager approval / RA signature gating downgrades to Low | High |
| ADCS-002 | ESC2 — any-purpose / no EKU template usable for auth; approval/RA-signature gating downgrades to Low | High |
| ADCS-003 | ESC3 — enrollment agent template/rights | High |
| ADCS-004 | ESC4 — template ACL writable by low-priv principals | High |
| ADCS-005 | ESC5 — CA/PKI object ACL writable | High |
| ADCS-006 | ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 flag on CA | High |
| ADCS-007 | ESC7 — CA management rights (ManageCA/ManageCertificates) | High |
| ADCS-008 | ESC8 — HTTP enrollment endpoint exposed / NTLM relay surface | Medium/High |
| ADCS-009 | ESC9/ESC10/ESC11 data-driven checks (NO_SECURITY_EXTENSION + enrollee subject, weak cert binding, unencrypted ICertPassage RPC) | High |

### 9.4 Activity (capture / sensor / live) — Phase 3

| Rule ID | Check | Severity | ATT&CK |
|---|---|---|---|
| ACT-001 | DCSync / DRSUAPI GetNCChanges observed | High | T1003.006 |
| ACT-002 | Remote service creation/start (svcctl) | High | T1543.003 |
| ACT-003 | Remote scheduled task registration (schrpc) | High | T1053.005 |
| ACT-004 | SMB share/file activity anomalies | Medium | — |
| ACT-005 | NTLM relay indicators (unsigned/relayed auth patterns) | High | — |
| ACT-006 | LLMNR/NBNS poisoning: explicit poisoned flag or conflicting responder/answer IPs for the same `(protocol, name, transaction_id)`; a single normal answer is not flagged | Medium | T1557.001 |
| ACT-007 | Kerberos anomalies: issued ticket enctype from decoded AS-REP/TGS-REP (`ticket_etype`, RC4=23) or roast pattern — client-offered AS-REQ/TGS-REQ etype lists are ignored | Medium | T1558 |
| ACT-008 | Remote registry persistence writes | Medium | — |
| ACT-009 | Event log clearing observed: classic MS-EVEN opnum 0, MS-EVEN6 `EvtRpcClearLog` (`f6beaff7-1e19-4fbb-9f8f-b89e2018337c` opnum 6), or 1102-equivalent event | High | T1070.001 |

Exact thresholds are configuration; ATT&CK mappings are finalized per rule during implementation and stored in the rule catalog.

---

## 10. Manticore boundary & utilization ledger

### 10.1 Integration

- Upstream module: `github.com/TheManticoreProject/Manticore` (Go 1.25.0, MIT, ~4,976 production `.go` files, ~1,147 test files).
- Vendored copy location: `third_party/manticore/` — the complete upstream repository copied by the maintainer. Treated as **read-only upstream**; never forked or patched in place. Any missing primitive is implemented under `internal/adapters` (optionally upstreamed later).
- Consumed via `go.mod` `require` + `replace` while the local copy is used.
- Companion dependency `github.com/TheManticoreProject/winacl` is also wrapped by adapters (ACL/SID parsing).

### 10.2 Adapter catalogue

| Adapter | Manticore packages | Produces (model) |
|---|---|---|
| `adapters/offline/ntds` | `windows/database/ese`, `windows/database/ntds`, `crypto/{nt,lm,rc4,aes/*,md4}` | accounts, hashes (secret refs), history, extended attributes incl. adminCount, full-SID keys, structured panic recovery |
| `adapters/offline/bootkey` | `windows/registry/regf` | boot key material (secret) |
| `adapters/offline/samlsa` | `windows/registry/regf`, `crypto/{rc4,aes/*,md4,dcc,dcc2}` | local accounts/hashes, LSA secrets, cached creds |
| `adapters/offline/hive` | `windows/registry/regf`, `windows/registry`, `windows/registry/regfile` | registry keys/values, deleted items, persistence candidates |
| `adapters/offline/keycred` | `windows/keycredentiallink/...`, `windows/cng/bcrypt/...` | key credentials, device/owner metadata |
| `adapters/offline/gmsa` | `windows/activedirectory/attributes`, `crypto/nt` | gMSA password metadata/secret refs (previous-password presence and interval ticks surfaced) |
| `adapters/offline/dsrepl` | `windows/activedirectory/replication/dsrepl` | replication metadata entities |
| `adapters/offline/dpapi` | (new code) + `crypto/pkcs7`, backup key material | DPAPI blob decryption (glue G4) |
| `adapters/acl` | `windows/ms-dtyp`, `winacl` | ACL/ACE entities, SIDs, effective rights inputs; domain-NC-scoped DCSync, WriteProperty GUID classification, ObjectType-aware deny/effective rights, path-local graph search |
| `adapters/directory` | `network/ldap` + `objects`, `schema`, `ldap_attributes`, `network/kerberos/v5`, `network/dns` | AD snapshot entities, ACLs, RBCD, keycred, templates, DCs |
| `adapters/kerberos` (+ `auth`) | `network/kerberos/v5` + `attacks`, `credcache/{ccache,keytab,kirbi}`, `sfu`, `mskile`, `pkinit`, `pac`, `gssapi`, `crypto/spnego` | tickets, TGT/TGS results, forged tickets, caches; read-only `auth` subpackage provides client construction, `KRB5CCNAME` fallback, realm-KDC/pinned KDC resolvers, and PKINIT KDC trust anchors/pinning without offensive operations |
| `adapters/smb` | `network/smb/{client,fingerprint,common/*}`, `network/smb/smb_v10/*`, `network/smb/smb_v20/*` | share/session/file data, SMB posture, server/sensor wrappers |
| `adapters/rpc` | `network/dcerpc/v5/{client,pdu,rpcserver,transport/*}`, `ms-protocols/{msproto,ms-srvs,ms-samr,ms-scmr,ms-rrp,ms-drsr,ms-tsch,ms-icpr}`, `interfaces/catalog`, `interfaces/*`, `network/dcerpc/v4` | RPC results, endpoint listings, catalog labels, server wrappers |
| `adapters/naming` | `network/llmnr/*`, `network/netbios/{nbns,nbt,nbdgm}` | name-service events/handlers wrappers |
| `adapters/capture` | Manticore SMB2 header, DCE/RPC PDU, SPNEGO/NTLM, Kerberos/LLMNR/NBNS decoders + ADIOE bounded PCAP/PCAPNG reader/interval reassembly | network session/event entities, activity telemetry inputs |
| `adapters/winutil` | `windows/errors/{nt_status,hresult,win32}`, `windows/guid`, `windows/kerberos/serviceprincipalname`, `windows/filesystem`, `windows/fileflags`, `network/{ip,dns,tcp}`, `encoding/{utf16,ascii}`, `utils`, `logger` | typed helpers, error lookup, IP/scope checks |

### 10.3 Complete utilization ledger (everything except IBM i)

Legend: **I** = Investigate, **O** = Operate, **E** = Emulate, **S** = shared/internal.

#### Offline & Windows internals

| Manticore package(s) | Capability | ADIOE use | ADIOE glue |
|---|---|---|---|
| `windows/database/ese` | ESE/JET parser: tables, catalog, cursors, typed row access, long values | I `adforensics` (NTDS + other ESE DBs) | Artifact table/column mapping |
| `windows/database/ntds` | PEK list decrypt (RC4/AES), hash/history decrypt, `Dump`, `SecretsdumpLine`, UAC/disabled | I `adforensics` | Boot-key derivation (G1), extended attributes (G8), exposure rules |
| `windows/registry/regf` | Hive read/write, class data, security, big data, tx-log replay, deleted recovery, `Save` | I `reghive` (+ offline edit-to-copy) | Persistence semantics, timeline, diff, boot-key |
| `windows/registry` | Typed `REG_*` value model | I `reghive`, shared | Rendering/reporting |
| `windows/registry/regfile` | `.reg` decode/encode | I `reghive` | Workspace ingest/render |
| `windows/keycredentiallink` (+ `version`, `source`, `usage`, `strength`, `customkeyinformation`, `key/material/{fek,fido}`, `utils`) | Parse/compose WHfB blobs; CNG/FIDO material; timestamps; integrity | I `adsnap`/`adforensics`; O `adops shadowcred` | Inventory/anomaly rules, PKINIT chain |
| `windows/cng/bcrypt` (+ `keys/{blob,headers,magic,types}`) | CNG key blobs: RSA, ECDH/ECDSA P-256/384/521, DSA (public/private) | S (keycred, PKINIT, ADCS) | Key/cert conversions |
| `windows/activedirectory/attributes` | gMSA `MSDS-MANAGEDPASSWORD_BLOB` parse/marshal | I `adsnap` exposure; O `adops gmsa` | LDAP read workflow, NT hash derivation, previous-password presence and query/unchanged interval ticks |
| `windows/activedirectory/replication/dsrepl` | `DS_REPL_*` blob parsers | I `adsnap`/`adforensics` replication forensics | Rules and report sections |
| `windows/ms-dtyp` (+ `winacl`) | SIDs, SD/ACL/ACE types | S | Effective-rights/path engine (G7) |
| `windows/guid` | GUID parse/format | S | — |
| `windows/kerberos/serviceprincipalname` | SPN parse | S | SPN inventory rules |
| `windows/errors` (`nt_status`, `hresult`, `win32`) | Error code names/descriptions | S + `ticketkit decode error` | Report diagnostics |
| `windows/fileflags`, `windows/filesystem` (+ `infoclass`) | Access flags, file info classes, FSCTL/notify | S | File metadata rendering |
| `windows/credentials` | Credential container for auth layers | S | Vault/policy integration |

#### Directory, Kerberos, SMB, RPC

| Manticore package(s) | Capability | ADIOE use | ADIOE glue |
|---|---|---|---|
| `network/ldap` (+ `ldap_attributes`, `objects`, `schema`) | Sessions (NTLM/Kerberos, StartTLS/LDAPS, channel binding, SASL sealing, paging), RootDSE, naming contexts, schema, queries, AD objects/domains, DC/RODC discovery | I `adsnap`; O `adops`/`adcsops` | Snapshot planner, normalized graph, diff |
| `network/ldap/rbcd.go` | RBCD descriptor build/parse/write/read/clear | I audit; O `adops rbcd` | End-to-end RBCD chain |
| `network/ldap/keycredentiallink.go` | KeyCredentialLink add/get/remove/filter | I audit; O `adops shadowcred` | Key generation + PKINIT + cleanup |
| `network/ldap/targeted_kerberoast.go` | Targeted kerberoast helper | O `adops` | — |
| `network/ldap/certificates.go` | Certificate template enumeration | I ADCS posture; O `adcsops` | ESC checks (G6) |
| `network/ldap/security_descriptors.go` | NT security descriptor retrieval with SD flags | I ACL audit; O ACL ops | G7 |
| `network/ldap/domain_controllers.go`, `rid.go`, `naming_contexts.go`, `utils.go` | DC/RODC discovery, SID filters, NC helpers | S | — |
| `network/kerberos/v5` client stack (`client.go`, `messages`, `crypto`, `iana`, `gssapi`) | AS/TGS, discovery, referrals, renew/validate/postdate, clock skew, session tickets | O `kerbops`; S (LDAP/SMB/RPC auth) | — |
| `network/kerberos/v5` `pkinit`, `fast`, `s4u`/`sfu`, `u2u`, `forward_proxy`, `renew`, `postdate` | PKINIT, FAST, S4U2Self/Proxy, U2U, proxy/forwarded TGT, renew, validate | O `kerbops`, `adops`, `adcsops`; E `scenarios` | End-to-end chains |
| `network/kerberos/v5` `asreproast`, `kerberoast`, `attacks` | AS-REP/Kerberoast + hashcat/john formatting | O `kerbops`; I exposure rules | — |
| `network/kerberos/v5` `forge.go`, `diamond_sapphire.go` | Golden/silver (`ForgeGolden`, `ForgeSilver`), diamond/sapphire PAC forgery | O `kerbops forge` | — |
| `network/kerberos/v5` `unpac.go`, `export.go`, `import.go`, `keytab.go` | UnPAC-the-hash; ccache/kirbi/keytab import/export | O `kerbops`/`adcsops`; S `ticketkit` | — |
| `network/kerberos/v5/mskile`, `iana` | PA-PAC-REQUEST/PAC-OPTIONS/SUPPORTED-ENCTYPES, constants | O option support (`--no-pac`), S | — |
| `network/kerberos/v5/credcache/{ccache,keytab,kirbi}` | Credential cache/keytab/kirbi codecs | S `ticketkit` | — |
| `network/gssapi`, `network/kerberos/v5/gssapi` | GSSAPI mechanism/context/seal/sign | S (LDAP SASL, RPC/SMB Kerberos) | — |
| `crypto/spnego` (+ `ntlm` stack, `acceptor.go`) | NTLM/SPNEGO initiator + **acceptor with capture-only mode**, MIC, key exchange, wire decoders | S; E `decoy` capture; O `relayops`; I `capscope` (SPNEGO/NTLM token + identity metadata decoding) | Sensor/relay logging |
| `network/smb/client` | Dialect-agnostic SMB client (SMB1 + SMB2 2.0.2–3.1.1), Direct TCP/NetBIOS, version preference | I `netenum`; O `winops`, `relayops` | Collection workflows, provenance |
| `network/smb/smb_v10/client`, `smb_v20/client` | Full SMB1/SMB2/3 client feature set: files/dirs, info classes, IOCTL/FSCTL, named pipes, compound, credits, locks, oplocks, leases, durable v2, DFS referrals, multichannel interface query, change notify, signing, SMB3 encryption/compression, Kerberos/NTLM sessions, relay seams | I/O `netenum`/`winops`/`relayops` | — |
| `network/smb/smb_v10/server`, `smb_v20/server` (+ `rpcpipe` srvsvc/wkssvc, `smb_v10/server` FS implementations, capture handlers) | Full SMB1 and SMB2/3 server: shares, IPC$ pipes, auth, signing/encryption, capture, `Credential.Hashcat()` | E `decoy`; O `relayops` | Sensor config/logging, default-off `--export-hashes` gating and atomic relay hash file |
| `network/smb/fingerprint` | Client identity profiles (OS strings, dialects, capabilities, NTLM version) | O identity control in `winops`; E `decoy`; S | — |
| `network/smb/common/{dfs,transport}`, message/commands/informationlevels/security/types/signing packages | Wire structures and transports | I `capscope` parsing; S | PCAP reader/reassembly |
| `network/dcerpc/v5/client` + transports `tcp`, `smb`, `smb2` | DCE/RPC connection-oriented: NTLM/Kerberos auth, header signing, NDR64, concurrency, bind features, raw `Call`/`Invoke`, relay seams | S RPC engine; I `netenum`; O `winops`/`adops`/`adcsops`; E `relayops` | Curated workflow layer, scope guard |
| `network/dcerpc/v5/rpcserver` | Server side: Dispatcher/Association, `Service`, NTLM/Kerberos auth, fragmentation, relay | E `decoy` fake RPC services; O `relayops` | Service stubs/logging |
| `network/dcerpc/v4` | Connectionless RPC (`ncadg_ip_udp`), EPM towers, mgmt | I/O legacy EPM/UDP recon (`netenum`) | — |
| `network/dcerpc/ndr`, `syntax` | NDR marshalling, syntax IDs | S | — |
| `network/dcerpc/interfaces/catalog` | Well-known RPC interface metadata DB (name/title/executable/service/protocol/pipes) | S; `netenum rpcdump` labels | — |
| `network/dcerpc/interfaces/<77 UUIDs>` (~1,738 function files) | Implemented RPC interfaces: LSARPC, SAMR, DRSUAPI, DSAOP, NETLOGON, DSSETUP, WINREG, SRVSVC, WKSSVC, SVCCTL, ATSVC, ITaskSchedulerService, eventlog, IEventService, **backupkey**, EFSRPC, spoolss/winspool/IRemoteWinspool/IRPCAsyncNotify/IRPCRemoteObject, NETDFS, FssagentRpc, DNSSERVER, DHCPSRV/2, RemoteFW, CLUSAPI, FAX, TermSrv*/IcaApi, inetinfo, W32Time, WINS, MSMQ (qm*), NSPI, FRS*, RAS/SASec/BITS/WDS, ICertPassage, IObjectExporter, IXnRemote, WindowsShutdown, and more | I `netenum` curated reads; O `winops`/`adops`/`adcsops` curated ops + generic RPC; E `decoy` server | Workflow wrappers; raw invoke escape hatch (operator only) |
| `network/dcerpc/v5/pdu` | DCE/RPC v5 PDU/header decoders (`PacketType`, Bind/Request/Response/Fault/BindAck/BindNak/Auth3) | I `capscope` capture events | Event extraction, per-stream context IDs |
| `network/dcerpc/ms-protocols/{ms-srvs,ms-samr,ms-scmr,ms-rrp,ms-drsr,ms-tsch,ms-icpr}` + `msproto` | High-level clients: shares/sessions/info; accounts/aliases/groups; services + CreateAndRun (delete-after-run cleanup); remote registry read/write; **DCSync/DCSyncAll/ReplicateNC/memberships/object existence/crack & verify names/supplemental creds**; tasks; ICertPassage; `TCPBinder` (`ncacn_ip_tcp`) | I `netenum`/`adsnap`; O `winops`/`adops`/`adcsops`; E `relayops` | End-to-end chains, configurable relay service names, raw TCP RPC |
| `windows/protocols/ms-*` (50+ protocol structure families, `ms-nrpc/securechannel` crypto, `ms-lsad`, `ms-lsat`, `ms-dcom`, etc.) | NDR protocol data types and supporting crypto | S via interfaces | — |
| `network/smb/smb_v21`, `smb_v30`, `smb_v302`, `smb_v311` dirs | Empty placeholders (SMB2.1–3.1.1 lives in `smb_v20`) | — | — |
| `network/smb/internal/wirediff` | Test helper | — (dev only) | — |

#### Naming, network helpers, crypto, encodings

| Manticore package(s) | Capability | ADIOE use | ADIOE glue |
|---|---|---|---|
| `network/llmnr` (+ `server`) | LLMNR parsing, UDP/TCP server, custom handlers, spoof handler | O `relayops`; E `decoy`; I `capscope` | Event logging |
| `network/netbios/nbns` | NBNS client, UDP/TCP servers, **spoof handler**, **redirect manager**, **node-status**, packet codec | O `relayops`; E `decoy`; I `capscope` | Event logging |
| `network/netbios/nbt`, `nbdgm` | NetBIOS-over-TCP framing; datagram codec | S (SMB over NBT); I `capscope` | — |
| `network/netbios/nbf` | Empty stub | — (placeholder) | — |
| `network/dns` | DNS lookup via chosen server + search suffix | S (DC/SPN discovery, scope resolution) | — |
| `network/ip` | IPv4/IPv6/CIDR/range/port-range types | S scope allowlist; `netenum` | Policy integration |
| `network/tcp` | Direct TCP framing transport | S (SMB transport) | — |
| `crypto/aes/{cfb8,cts}`, `cmac`, `rc4`, `md4`, `nfold` | Kerberos/SMB3/NTLM crypto primitives | S; raw MD4 in DPAPI/gMSA adapters (not only UTF-16LE `crypto/nt`) | Directory/offline hash derivation |
| `crypto/lm`, `nt` | NTLM hash computation (`crypto/nt` reserved for UTF-16LE password strings) | S; `ticketkit hash` | - |
| `crypto/ntlmv1`, `ntlmv2` | NTLMv1/v2 response computation | S (auth, relay, capture analysis) | — |
| `crypto/dcc`, `dcc2` | MSCache v1/v2 hashing | I cached creds; S `ticketkit hash` | — |
| `crypto/gppp` | GPP cpassword decryption | I GPP audit; O loot; `ticketkit gpp` | — |
| `crypto/pkcs7` | PKCS#7 handling | S (GPP, certs, PFX) | — |
| `crypto/uuid` (v1–v8) | UUID generation/parsing | S | — |
| `encoding/utf16`, `encoding/ascii` | Text encodings | S | — |
| `encoding/ebcdic` (+ `cp037`, `cp500`) | EBCDIC tables | **Excluded with IBM i** | — |
| `logger`, `utils` | Logging; bytes/path/random/strings/time helpers | S | — |

### 10.4 Exclusions ledger (everything not utilized, with reason)

| Item | Reason |
|---|---|
| `ibmi/`, `network/ibmi/` (all subpackages) | Product decision: IBM i / AS/400 out of scope |
| `encoding/ebcdic`, `encoding/ebcdic/cp037`, `encoding/ebcdic/cp500` | IBM i-only encoding tables |
| `network/netbios/nbf` | Empty stub, no capability |
| `network/smb/smb_v21`, `smb_v30`, `smb_v302`, `smb_v311` | Empty directories; dialects implemented in `smb_v20` |
| Root `main.go` and CLI tests | Upstream PoC; replaced by ADIOE binaries |
| `windows/errors/errgen`, `smb/internal/wirediff`, `docs/gen_roadmap_graph.py`, `.claude/`, testdata | Upstream dev-only tooling/fixtures |
| Manticore roadmap color labels | Stale heuristic; not used |

Everything else in Manticore is mapped in §10.3 to a pillar, shared engine, or ADIOE utility.

---

## 11. Glue modules ADIOE builds outside Manticore

These are the capabilities Manticore does not provide; they are implemented in `internal/adapters` (parsing/crypto glue) or `internal/core`/`internal/packs` (analysis/workflow). Each needs its own test vectors.

| ID | Module | Spec | Built on |
|---|---|---|---|
| G1 | Boot-key derivation | Read `SYSTEM\<ControlSet>\Control\Lsa\{JD,Skew1,GBG,Data}` class data via `regf.GetClass`; decode hex; apply boot-key permutation to produce 16-byte key. Verify against known vectors. | `windows/registry/regf` |
| G2 | SAM hash decryption | Parse `SAM\Domains\Account\Users\<RID>\F` and `V`; derive hashed boot key; decrypt LM/NT hashes (RC4/AES per revision) and history. Export secretsdump-compatible lines. | `regf`, `crypto/{rc4,aes/*,md4}` |
| G3 | LSA secrets & cached credentials | Parse `SECURITY\Policy\{PolSecretEncryptionKey,PolEKList}` to derive LSA key; decrypt LSA secrets and `DPAPI_SYSTEM`; parse `SECURITY\Cache` into DCC/DCC2 values. | `regf`, `crypto/{dcc,dcc2,...}` |
| G4 | DPAPI | Retrieve/unwrap domain backup key via MS-BKRP (`interfaces/.../3dde7c30...`); decrypt DPAPI masterkeys and blobs (user password/SID keys); offline decrypt command using recovered backup key. | backupkey interface functions, `crypto/pkcs7`, new AES/HMAC glue |
| G5 | gMSA read workflow | LDAP query for `msDS-ManagedPassword` on gMSA objects; parse via `attributes.ParseManagedPasswordBlob`; derive NT hash; record permission requirement and secret handling. | `network/ldap`, `activedirectory/attributes`, `crypto/nt` |
| G6 | ADCS engine | Enumerate templates/CAs via LDAP; ESC rule checks (data-driven); CSR generation; request via `ms-icpr.Request` over `\cert`; PFX/cert handling; chain into PKINIT → TGT → UnPAC. Web enrollment is backlog. | `network/ldap`, `ms-icpr`, `crypto/pkcs7`/PFX, `windows/cng/bcrypt`, `kerberos` PKINIT + UnPAC |
| G7 | ACL / attack-path engine | Parse SDs (LDAP/SMB/NTDS) through winacl into ACE entities; compute effective rights (inheritance, object-type GUIDs, control bits, deny-wins); dangerous-ACE rules; domain-NC-scoped DCSync and WriteProperty GUID classification; path-local principal-to-principal path search; baseline diff of ACLs. | `winacl`, `windows/ms-dtyp`, `network/ldap`, `ese` |
| G8 | Extended NTDS attribute projection | Use `ese` row API to read additional AD attributes beyond `ntds.Dump`'s fixed set (SPNs, pwdLastSet, lastLogonTimestamp, sIDHistory, adminCount via `ATTj589974`, userPrincipalName) with full-SID entity keys, trailing-RID byte-order handling, and parser panic recovery. | `windows/database/ese`, `windows/ms-dtyp` |
| G9 | Registry persistence semantics & rules | Artifact-aware rules and timeline normalization over hive data (see §9.2), including deleted/recovered keys and TxLog states. | `regf`, core rules |
| G10 | Capture ingestion | Custom stdlib bounded PCAP/PCAPNG reader (32-bit link types including SLL2 276); interval-based modular-sequence TCP reassembly; resource budgets (default 128 MiB reassembled); sessionization; Manticore SMB2/DCE-RPC/SPNEGO-NTLM/Kerberos/LLMNR/NBNS decoders; event extraction and activity rules. | Manticore message packages + ADIOE PCAP/reassembly glue (D-018, D-030, D-032) |
| G11 | EVTX offline parser | Offline Windows Event Log parsing (event records, XML/JSON) — backlog after Phase 3; live event log reads come from Manticore's eventlog interfaces. | New code |
| G12 | Platform core | Workspace store (schema v2, WAL) & migrations, single-pass atomic manifest ingest with full-SHA-256 dedup, hash-chained audit with OS advisory locks and O(1) tail append, read-only verification (FK/evidence/symlink checks), capability registry, fail-closed policy gate with pinned resolved endpoints (incl. KDC TCP/88 endpoints and pinned KDC resolver), vault v2 (`ADIOEV2` Argon2id + AES-256-GCM, v1 decrypt compatibility), redaction, report renderers (md/html/json/yaml/csv), global CLI flags/exit codes, credential input helpers. | stdlib + `modernc.org/sqlite` + `x/crypto` + `x/term` |
| G13 | Server sensor & relay orchestration | Wire pre-bound SMB/RPC/LLMNR/NBNS servers with fail-closed pre-effect audit, capture handlers, SPNEGO acceptor and relay seams into configured listeners; explicit LLMNR/NBNS bind/name allowlists; event schema; relay target loop with policy checks, dedup, configurable service name, and default-off Hashcat export gating. | SMB servers, `rpcserver`, `llmnr`, `nbns`, `spnego`, relay seams |

---

## 12. Testing, fixtures, CI

- **Unit tests**: 81 `*_test.go` files cover adapters, rules, policy gate, vault (v2/custom params/v1 decrypt/key cleanup), workspace/audit chain/WAL/ingest/locks/verify, CLI globals/credentials/redaction, and renderers. No live network calls in default unit tests.
- **Fixture strategy**:
  - Synthetic ESE database builder (as in `ntds/dump_test.go`) for NTDS projection, AdminCount, full-SID and corrupt-input panic-recovery tests.
  - Synthetic registry hive builders for boot-key/SAM/LSA/persistence vectors.
  - Fixed/synthetic vectors for PEK/hash decryption, boot key, SAM, LSA, DPAPI (including HMAC-before-decrypt), ACL/SDDL GUIDs, keycredentiallink blobs, and gMSA metadata.
  - Golden/round-trip tests for Kerberos/ticket conversion, GPP, DCC/DCC2, PKINIT trust configuration, and credential-source helpers.
  - Fake transports/resolvers and in-memory pipe dialers for `netenum`/`adops`/`adcsops`/`kerbops` workflows, pinned endpoints and EPM port revalidation.
  - Small synthetic classic PCAP/PCAPNG/TCP fixtures for `capscope` (link types incl. SLL2, wraparound, DCE context IDs, SMB2/DCE/NTLM/SPNEGO decoders, AS-REP/TGS-REP, LLMNR/NBNS answers, hostile limit/gap cases).
- **Rule tests**: each rule has positive, negative and boundary fixtures; rule metadata (ID/severity/ATT&CK) asserted; ACT-006 conflict correlation, ACT-007 issued enctype and ACT-009 MS-EVEN6 opnum 6 covered.
- **Security invariants tests**: mechanical import-boundary/investigator-linkage/no-direct-dial/IBM i exclusion tests; policy gate denies mutating capabilities in `investigate` profile; scope enforcement on DNS-resolved IPs, exclusions and ports; pinned endpoints for wired callers; relay/coercion/decoy bind endpoint validation; LLMNR bind/name allowlist validation; secrets absent from reports/audit; manifest/audit/symlink/FK/evidence tamper detection returns exit 4; vault round-trip/wrong passphrase/tamper/v1 compatibility; global CLI flags and exit 10 findings threshold; credential env/stdin/hidden prompt; audit lock concurrency and O(1) append/tamper checks. Redirect/referral scope validation and verified-TLS hostname dialing remain documented residuals.
- **End-to-end fixture tests**: `triage`/`audit`/`diff`/`report` produce deterministic JSON/HTML/Markdown/YAML/CSV with normalized timestamps; snapshot tests; scenario cleanup/confirm/reserved-key tests; release-script SPDX/license/replacement-module invariants.
- **Integration tests**: env-gated (`ADIOE_INTEGRATION_*`) against lab AD/SMB/RPC endpoints; a single env-gated live `adsnap` test exists today; never run by default.
- **CI**: `.github/workflows/ci.yml` runs a Linux/Windows/macOS build/vet matrix with `CGO_ENABLED=0`, `go test -count=1 ./...` (includes boundary tests), and a race job covering `./internal/core/... ./internal/cli ./internal/packs/operate/internal/oprun ./internal/packs/operate/relayops ./internal/packs/emulate/... ./internal/adapters/smb ./internal/adapters/naming ./internal/adapters/capture`.
- **Release**: `scripts/build-release.ps1` builds per-pillar bundles for six targets with `-trimpath -buildvcs=false`, SPDX 2.3 SBOM, `SHA256SUMS.txt`, third-party notices, deterministic/SourceDateEpoch archives with Unix executable modes, and an external signing-tool hook (`-RequireSigning`). `release.yml` uploads tagged artifacts; publishing and mandatory signing remain an open release-hardening item.

---

## 13. Roadmap & milestones

### Phase 0 — Foundation (bootstrap) — **implemented 2026-12-20**
- `go.mod` wiring `third_party/manticore` via `replace`, module `github.com/Ganron007/AD-IOE`, `go 1.25.0`; `modernc.org/sqlite v1.55.0` pinned (later versions require Go 1.26; see D-014); `golang.org/x/crypto v0.54.0`.
- `internal/core/model` (entities/relations/findings/evidence/snapshots/timeline, validation); `workspace` (init/open/validate, manifest with SHA-256 + stored-path checks, hash-chained audit log, SQLite store with schema v1 + integrity checks, full `Verify`); `policy` (capability manifest, profiles `investigate`/`operate`/`lab`, scope validation/matching, fail-closed gate with `DenialError`); `vault` (Argon2id + AES-256-GCM envelope, 0600 file helpers); placeholder `rules`/`report`/`pipeline` packages.
- `internal/cli` exit codes, version, `StringList` flag helper, `AuthFlags` (aliases), `RedactArgs`, `WriteJSON`.
- `internal/adapters` initial skeleton packages for every planned adapter (`offline`, `acl`, `directory`, `kerberos`, `smb`, `rpc`, `naming`, `capture`, `winutil`); `winutil` wraps Manticore `windows/errors` decode as the first boundary test. Grep confirms all Manticore imports live only under `internal/adapters`.
- `internal/packs/utility/workspace` + `cmd/adioe-workspace` (`init`, `info`, `verify`, `report` stub, `version`, `help`) with end-to-end CLI tests (init/verify exit 0, tamper → exit 4, policy tests, audit tamper).
- `.github/workflows/ci.yml` (ubuntu/windows/macos, `CGO_ENABLED=0`, build/vet/test).
- **Verified**: `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `go test -count=1 ./...` all pass; smoke test of built `adioe-workspace.exe` passes (init → verify 0; tampered manifest → verify 4).

### Phase 1 — Offline Investigate (v0.1) — **implemented 2026-12-20**
- Glue G1 boot key, G2 SAM hashes (RC4/AES), G3 LSA secrets + cached DCC2, G8 NTDS extended projection (D-015), registry entity walk/recovery/log replay, `.reg` parsing, and report renderers.
- `adioe-adforensics`: bootkey, SAM, LSA/cache, NTDS, triage, audit/report, export-secrets, KeyCredentialLink listing, and offline DPAPI decrypt.
- `adioe-reghive`: triage, ls/get/dump/search/recover/timeline/diff/from-reg/to-reg, offline edit-to-copy, and log replay.
- Rule engine: AD-EXP-001–016, REG-PER-001–010, REG-REC-001; evidence required and deterministic severity ordering.
- `adioe-ticketkit`: inspect/convert/hash/GPP/error/SPN/GUID decode.
- **Verified**: full build/vet/test pass; offline fixtures cover triage, reports, secret exclusion, explicit export, and tamper detection.

### Phase 2 — Live AD + core Operate (v0.2) — **implemented 2026-12-20**
- Directory adapter: LDAP snapshot normalization for accounts/groups/domains/trusts, binary SD/ACL projection, KeyCredentialLink entities, replication metadata, ADCS template/CA/PKI inventory, gMSA, RBCD, and ACL writes.
- G7 ACL engine: effective rights, dangerous ACE classification, DCSync detection, graph/path search, baseline ACE diff, and grant/remove/exploit operations.
- G4 DPAPI: MS-BKRP retrieval wrapper plus offline master-key/blob/domain-backup-key decryption.
- Rules: AD-PER-001–004 and ADCS-001–009 registered with positive/negative tests.
- `adioe-adsnap`: snapshot/audit/diff/report, ACL check/paths, keycred list, ADCS enumerate/posture, replication analysis, baseline annotations/findings.
- `adioe-netenum`: SMB posture/shares/sessions/files plus EPM, srvsvc, svcctl, schrpc, winreg, eventlog, LSA, TermSrv, printers, DNS, DHCP, DFS, VSS, and catalog reads; failed reads audited.
- `adioe-kerbops`: complete designed command set including S4U/U2U/forward/proxy, FAST/postdate/no-PAC, all four forge modes, UnPAC, renew/validate.
- `adioe-adops`: DCSync, RBCD read/write/clear/exploit, gMSA, targeted Kerberoast, shadow credential add/auth/list/remove, ACL ops, backupkey, SAMR reads, explicit secret export.
- `adioe-adcsops`: CA/template/ACL inventory and posture, ICertPassage request, PKINIT/PFX, chain.
- `adioe-winops`: SCMR/TSCH exec, services/tasks, registry/file writes, coercion, event-log clear, raw RPC, admin wrappers.
- **Verified**: build/vet/test and policy/dry-run/audit tests pass. Live AD/KDC/CA interoperability remains env-gated lab validation.

### Phase 3 — Host ops, relay, decoys, capture, scenarios (v0.3) — **implemented 2026-12-20**
- G10: custom stdlib PCAP/PCAPNG reader, TCP reassembly, UDP name-service decoding, protocol event extraction, and ACT-001–009.
- G13: SMB1/SMB2 decoy servers, capture-only NTLM handlers, LLMNR/NBNS listeners, and SMB2 relay engine with scope-checked targets.
- `adioe-capscope`: pcap ingest, sessions/events/timeline/find/report.
- `adioe-relayops`: poison/listen/relay.
- `adioe-decoy`: YAML-configured SMB/LLMNR/NBNS sensor, JSONL output, config validation.
- `adioe-scenarios`: YAML runner, operate registry, sequence/assert/cleanup, timeline/report, built-in scenario library.
- **Verified**: synthetic capture fixtures, listener start/stop, dry-run/denial/audit tests. Live relay target success requires an isolated lab and remains signing-limited by design.

### Phase 4 — Hardening & v1.0 — **implemented 2026-12-20**
- Reproducible Windows/Linux/macOS amd64/arm64 bundle script, SPDX 2.3 SBOM, SHA-256 checksums, third-party notices, external signing hooks, CI matrix/race job, and release workflow.
- Documentation: README, user guide, cookbook, architecture, security/threat model, and updated decision log.
- **Verified**: pure-Go build/vet/full default tests/import-boundary tests pass. Actual signed artifacts require maintainer signing credentials; live protocol validation requires an authorized lab.

### Additional hardening (2026-12-26–30) — **implemented/validated offline**
- Adapter and audit isolation: structural read/write adapter split (read-only investigator linkage), mandatory pre-effect operate audit, policy target boundary with resolved/pinned endpoints, workspace schema v2, and ACL/LDAP/KeyCredentialLink/ADCS/report/capture fixes.
- LDAP, output and capture controls: scenario cleanup/confirm safety, plain-TCP LDAP NTLM sealing, DPAPI HMAC order, `ICertPassage` validation, atomic `0600`/`0700` helpers, Manticore `TargetedKerberoast`, reproducible SPDX/zip release packaging, listener pre-bind/relay cleanup, report escaping/provenance, bounded capture parsing (128 MiB reassembled default), and pinned operate endpoints.
- Credential, Kerberos and workspace integrity (`D-033`): ACL context/GUID semantics, workspace verification/WAL/single-pass ingest/OS audit locks, credential input and redaction hardening, `KRB5CCNAME`/`--realm-kdc`/pinned KDC resolver plus SMB/RPC/DRSR/LDAP wiring, ADCS approval fields, offline NTDS AdminCount/full SID/panic recovery, and expanded CI race matrix.
- Vault, CLI, capture and relay (`D-032`): vault v2, global CLI/YAML/`--save-secrets`/`--fail-on` wiring across all 14 binaries, capture decoder modernization and activity-rule accuracy, relay dedup/service name/raw TCP RPC/pinned+panic audit, and default-off Hashcat export gating.
- **Verified**: pure-Go build/vet/full/shuffled tests, race matrix, module verification, boundary tests, release packaging checks, and `third_party/manticore` read-only check pass. Live lab validation and signed artifacts remain environment activities; the release publish/signing gate remains open.

### Post-1.0 optional backlog
- Offline EVTX parsing (G11), optional `adioe` launcher, additional curated admin workflows, and a third-party rule plugin API.
- Deferred Post-1.0 sub-items: verified-LDAPS/StartTLS pinning upstream, fully incremental PCAP/PCAPNG streaming + `capscope` event-sink migration + CLI capture limits + `if_tsresol`, SARIF 2.1.0 renderer, and externally anchored signed audit checkpoints.
- Open SDK/feature expansions: LLMNR IPv6/TCP, SMB fingerprint, DCE/RPC v4, SMB3 encryption/multichannel/DFS/re-auth relay, DRSUAPI replication forensics/NGC/supplemental credentials, NBNS NodeStatus/TCPServer, read-only local group/registry ACL/backup wrappers, and Netlogon `ms-nrpc` trust/DC topology enumeration; plus the release workflow publish/sign gate.

---

## 14. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Scope creep across 14 tools | Follow phases; core contracts first; vertical slices with tests; everything not in this doc is backlog |
| Offensive code flagged by AV/EDR | Separate operator binaries/bundle; investigator binaries linked read-only; no dual-use code paths |
| Missing upstream primitives (boot key, SAM/LSA, DPAPI, EVTX, capture) | Glue modules G1–G13 with vectors/fixtures; keep inside adapters; optionally upstream later |
| Manticore upstream drift / local copy divergence | Pin vendored copy `third_party/manticore`; adapters isolate; keep an upstream-pin note in `go.mod`/build metadata |
| Hallucinating library APIs | Always verify in `third_party/manticore` source; record verified facts in relevant adapter tests and documentation |
| Test fixtures hard to build (NTDS/SAM/LSA) | Reuse Manticore synthetic fixture patterns; cross-validated vectors; small real fixtures where lawful |
| Policy/safety bugs | Security invariant tests; fail-closed gate; audit before execution; scope checks on resolved targets |
| Secrets leakage | Redaction by default; encrypted vault opt-in; 0600 exports; audit/log hygiene; tests asserting absence |
| Go 1.25 toolchain requirement | Document prerequisite; CI uses go.mod version |
| License obligations | AD-IOE, Manticore and winacl are MIT; retain copyright notices |
| Complex relay/deception behavior | Lab-only integration tests; explicit warnings; scope-only bind/relay targets |

---

## 15. Decision log

| ID | Decision |
|---|---|
| D-001 | Product/repository name **AD-IOE**; suite acronym **ADIOE** = AD Investigate · Operate · Emulate. |
| D-002 | IBM i / AS/400 excluded entirely (`ibmi`, `network/ibmi`, `encoding/ebcdic*`). |
| D-003 | Manticore is a pinned MIT dependency, vendored read-only at `third_party/manticore/`; never forked; all Manticore/winacl imports isolated in `internal/adapters`. |
| D-004 | Modular tool suite (separate binaries per capability) rather than a single monolith; distributed in pillar bundles (`Investigate`, `Operate`, `Emulate`, `Suite`). |
| D-005 | Split at the mutation boundary: read-only tools separate from mutating/destructive tools; investigator bundle read-only by construction. |
| D-006 | Workspace container `<name>.adioe/` with `workspace.json`, `manifest.jsonl`, `audit.jsonl`, `workspace.db` (SQLite via `modernc.org/sqlite`), `raw/`, `reports/`, `exports/`, optional `vault.bin`. |
| D-007 | Policy profiles: `investigate` (read-only default), `operate` (requires `kind=engagement` workspace + authorization + scope + `--authorized`), `lab`; `destructive` requires `--confirm`; hash-chained audit log for all invocations/actions. |
| D-008 | Pure Go, `CGO_ENABLED=0`, Go 1.25.0; canonical Go module path `github.com/Ganron007/AD-IOE` (see D-031). |
| D-009 | Secrets never in reports/audit by default; opt-in encrypted vault (`--save-secrets`, Argon2id + AES-256-GCM) and explicit 0600 exports. |
| D-010 | Binary naming `adioe-<tool>`; shared workspace utility `adioe-workspace`; shared ticket utility `adioe-ticketkit`. |
| D-011 | Canonical plan/architecture is `docs/ARCHITECTURE.md`; the decision log is updated when decisions change. |
| D-012 | Architecture layers: `internal/core` (no Manticore/adapters/packs imports) ← `internal/adapters` (only Manticore/winacl importer) ← `internal/packs` ← `cmd`. |
| D-013 | Entity/finding/evidence schemas and provenance rules as specified in §7; every finding requires evidence refs. |
| D-014 | SQLite driver pinned to `modernc.org/sqlite v1.55.0` (the newest release whose Go directive is Go 1.25.0) so the module keeps `go 1.25.0`; later versions require Go 1.26. Toolchain installed locally is Go 1.27.5; builds use `CGO_ENABLED=0`. |
| D-015 | Offline NTDS extended attributes are resolved by well-known AD attribute IDs mapped to the existence of an `ATT<x><id>` ESE column: pwdLastSet 589920, lastLogon 589876, lastLogonTimestamp 591520, sIDHistory 590433, servicePrincipalName 590595, userPrincipalName 590480, adminCount 589974. Schema-row dynamic discovery was intentionally avoided (schema columns use IDs above the 16-bit tagged range supported by Manticore's ESE reader). Entity keys use the full standard SID parsed from the raw `objectSid` (NTDS trailing RID is big-endian) with `rid` retained in data; parser panics are converted into structured errors. |
| D-016 | Every operate capability must execute through the shared `oprun` envelope: engagement workspace required, policy gate fail-closed (exit 3 on denial), `--dry-run` performs policy check + audit only with no network I/O, and every execution appends a hash-chained audit record whose result/artifacts never contain secret material (secrets are printed to stdout by the command). |
| D-017 | Live AD snapshots are normalized into the same model entities the offline rules already consume (`account`, `group`, `domain`, `trust`, plus `certificate_template`), so the rule engine and report pipeline are reused unchanged between offline and live sources. |
| D-018 | Capture ingestion uses an ADIOE-owned stdlib PCAP/PCAPNG reader and TCP reassembler rather than adding gopacket/pcapgo; Manticore protocol decoders are still used for event extraction. PCAPNG timestamp-resolution options are a documented limitation. |
| D-019 | Decoy and scenario configuration use `gopkg.in/yaml.v3`; scenario execution goes through a shared operate capability registry, the sole allowed emulate→operate cross-pack dependency. |
| D-020 | Releases use `scripts/build-release.ps1` with `-trimpath -buildvcs=false`, per-pillar bundles, SPDX 2.3 SBOM, SHA-256 checksums, third-party notices, and an external signing-tool hook. |
| D-021 | Offline DPAPI implements common 3DES/AES-256, SHA1/SHA512, password/SID/hash, and RSA domain backup-key flows; unsupported credential-history/Protected Users variants are documented rather than silently approximated. |
| D-022 | SMB2 and DCE/RPC relay use Manticore's cross-session/bind relay seams. Because the victim session key is never learned, outbound relayed sessions are unsigned and cannot satisfy targets requiring SMB signing or DCE/RPC integrity/privacy. |
| D-023 | PKCS#12/PFX input for PKINIT uses `software.sslmate.com/src/go-pkcs12`; PEM certificate/key input remains supported. |
| D-024 | Adapter packages are split at the read/write boundary: `smb/read`, `rpc/read`, `directory/read`, `acl/modify`, `keycred/compose`, `kerberos/ticket`, and read-only `kerberos/auth` (client authentication setup only: `ClientOptions`, `BuildClient`, `PinnedKDCResolver`, credential validation, `KRB5CCNAME` fallback, realm-KDC/pinned resolvers, PKINIT trust helpers). Investigator binaries may link only read-side packages (`smb/read`, `rpc/read`, `directory/read`, base `acl`/`keycred`, `kerberos/auth`, `kerberos/ticket`); root mutating adapters (`smb`, `rpc`, `directory`, `kerberos`) and mutating subpackages are operate/emulate-only. `internal/testutil/boundary_test.go` walks transitive first-party dependencies from every investigator `cmd/adioe-*` binary to enforce this boundary. |
| D-025 | Arbitrary raw RPC invocation, relay, and shadow-credential removal without a specific identifier are destructive capabilities: they require `--confirm`, and shadow-credential removal requires `--identifier` or explicit `--all`. |
| D-026 | Workspace SQLite schema v2 adds finding subjects and unique relations, with migrations from v1. Snapshot consumers select the latest snapshot by kind, and time ordering uses SQLite `julianday` rather than variable-width RFC3339 text. |
| D-027 | The `lab` profile does not waive target validation. Loopback/local fixtures are allowed without an engagement; every non-loopback mutation still requires a workspace scope and a valid engagement authorization. |
| D-028 | Policy authorization uses structured `Endpoint{Host, Port}` targets and an injectable resolver: `Gate.Authorize` resolves A/AAAA, applies exclusions to every resolved address, enforces `Scope.Ports`, and returns pinned endpoints. `Gate.Preview` is lexical-only for `--dry-run`. `netenum`, `winops`, `adops`, `kerbops`, `adcsops`, relay/poison/decoy listener endpoints, and `adsnap` plain/Kerberos LDAP use approved pinned endpoints selected by exact `(host, port)` and fail closed if the intended endpoint is missing; pinned LDAP sets Manticore's logical SPN/NTLM target-name hostname for both Kerberos and NTLM. `kerbops` authorizes/pins the home KDC and explicit `--realm-kdc` hosts on TCP/88; when Kerberos (`-k`) is enabled in `adsnap`/`netenum`/`adops`/`adcsops`/`winops`, TCP/88 KDC endpoints (home KDC and explicit `--realm-kdc` hosts) are likewise authorized/pinned and adapter `KDC`/`RealmKDCs` fields receive pinned IPs while logical hostnames remain in `Host`/`ServerName`/`SPN`. **Verified LDAPS/StartTLS:** Option A interim (resolved-address validation at authorization, logical-hostname dial, documented DNS-rebinding residual) + Option C upstream backlog (`SetTLSServerName`/`SetDialHost` in Manticore; no `third_party/manticore` edits per D-003). |
| D-029 | Engagement authorization requires `authorized_by`, a non-empty `reference`, and explicit `valid_from`/`valid_until` with `valid_until` after `valid_from`. Unbounded or untraceable authorizations are rejected. |
| D-030 | LDAP, output, scenario and capture hardening: shared LDAP session helper (`directory/internal/ldapcore`) enables NTLM sealing for plain-TCP non-anonymous binds and preserves logical hostname for pinned SPN/NTLM TargetName; secret/evidence outputs use atomic `0600`/`0700` helpers; scenario YAML destructive steps require both YAML `confirm:true` and flag-only CLI `--confirm`; scenario reserved keys are rejected; capture parsing is resource-bounded including a global 128 MiB reassembled-byte budget (full incremental streaming parser, capscope event-sink migration, CLI limit flags, and PCAPNG `if_tsresol` deferred Post-1.0). |
| D-031 | Public repository identity is `github.com/Ganron007/AD-IOE`; the Go module path matches that canonical path. AD-IOE is distributed under the MIT License, with Manticore and winacl MIT notices retained. |
| D-032 | Vault, CLI, capture and relay hardening: vault format v2 (`ADIOEV2\n`) stores bounded AAD-authenticated Argon2id params and remains v1-decrypt-compatible with atomic `0600` writes and key zeroing; all 14 binaries honor the global CLI contract (`--debug`/`--quiet`/`--no-color`/`--save-secrets`/`--fail-on`) with exit 10 findings thresholds and YAML reports (SARIF 2.1.0 deferred); capture parsing uses Manticore SMB2/DCE-RPC/PDU/SPNEGO-NTLM decoders with correct PTYPE labels, wide link types, modular TCP wraparound, AS-REP/TGS-REP decoding, per-stream DCE context maps, and `Manticore/crypto/md4`; activity rules ACT-006/007/009 correlate answers, use issued ticket enctypes, and detect MS-EVEN6 opnum 6; relay dedups attempts (`--no-dedup`), supports configurable service names, `--transport tcp` raw RPC, pinned-endpoint/panic audit records, and default-off Hashcat export gating (`--export-hashes`, atomic `0600` relay export). |
| D-033 | Credential, workspace, ACL and Kerberos hardening: offline NTDS keys use full standard SIDs with `adminCount` (`ATTj589974`) projection and parser panic recovery; credential input adds `--password-env`/`--password-stdin`/`--password-prompt` (hidden `x/term.ReadPassword` restricted to credentials and vault passphrases, never `--confirm`) with type-aware redaction; Kerberos adds `KRB5CCNAME` fallback, repeatable `--realm-kdc REALM=HOST`, and a pinned KDC resolver that fails unmapped realms closed, wired through SMB/RPC/DRSR/LDAP; workspace uses WAL, single-pass atomic full-SHA-256 ingest, O(1) tail audit append with OS advisory locks, and fail-closed read-only verification (symlink rejection, SQLite integrity, FK check, finding-evidence-to-manifest check; external signed checkpoints deferred Post-1.0); ACL evaluation scopes DCSync to domain-NC allow, non-inherit-only ACEs, classifies WriteProperty GUIDs, and uses ObjectType-aware rights/path-local visited sets; ADCS-001/002 project manager-approval/RA-signature gating; CI race matrix covers core/CLI/oprun/relayops/emulate/SMB/naming/capture. |
| D-034 | Endpoint and Kerberos transport hardening: Kerberos `msproto.TCPBinder` for raw DCE/RPC over TCP sets `AuthLevelPktPrivacy`; all live Kerberos packs (including `kerbops`) authorize/pin TCP/88 KDC endpoints for the home KDC and explicit `--realm-kdc` hosts; `adops shadowcred auth` requires only the KDC endpoint and batches NT hash plus optional ccache into one vault write/passphrase prompt; pinned endpoint selection matches exact `(host, port)` and fails closed. |

---

## 16. Open questions and resolved choices

1. **Resolved:** canonical module path is `github.com/Ganron007/AD-IOE`; repository license is MIT (see `LICENSE`).
2. The optional `adioe` launcher remains post-1.0.
3. **Resolved:** custom stdlib PCAP/PCAPNG reader (D-018).
4. **Resolved for v1.0:** rule thresholds are code defaults; CLI/config override plumbing is post-1.0.
5. Offline EVTX parsing (G11) remains post-1.0.
6. **Resolved:** `adsnap --read-gmsa` remains an opt-in, audited Investigate read.
7. **Resolved:** destructive confirmation is flag-only (`--confirm`) for deterministic non-interactive automation; no TTY prompt is used.
8. **Resolved:** credential secrets use `--password-env`, `--password-stdin`, or hidden `--password-prompt` (`ticketkit` secrets use `--stdin`/hidden prompt); `x/term.ReadPassword` is never used for `--confirm`.
9. **Resolved:** verified-LDAPS/StartTLS pinning uses the Option A interim (resolved-address validation at authorization, logical-hostname dial with documented DNS-rebinding residual); separate TLS `ServerName`/dial-host support is an upstream Manticore backlog request.
10. **Resolved:** opt-in `--save-secrets` stores explicit secret exports in vault v2 (`ADIOEV2`) via hidden passphrase prompts; default outputs omit secret material.
