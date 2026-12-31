# AD-IOE User Guide

- **Product:** AD-IOE (`ADIOE` — AD Investigate · Operate · Emulate)
- **Version:** 1.0.0
- **Compatibility:** Go 1.25+ · `CGO_ENABLED=0` · Windows, Linux, macOS
- **Updated:** 2027-01-01

This guide describes installation, workspace setup, safety rules, target authorization, all 14
tools, and known operational limits. For recipe-style examples see [`COOKBOOK.md`](COOKBOOK.md).

---

## 1. Build and install

Requirements: Go 1.25 or newer; no C toolchain.

```powershell
cd .\AD-IOE
$env:CGO_ENABLED = '0'
go build -o .\bin\ .\cmd\...
$env:PATH = "$PWD\bin;$env:PATH"
```

Every binary accepts `--help` / `version`. Exit codes:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Runtime error |
| 2 | Usage or argument error |
| 3 | Policy / authorization / scope denial |
| 4 | Workspace verification failure |
| 10 | Findings threshold (`--fail-on`; wired to findings/report commands in `adforensics`, `reghive`, `adsnap`, `capscope`, and `workspace report`) |

---

## 2. Workspaces and authorization

A workspace `<name>.adioe/` contains:

```text
workspace.json     identity, kind, profile, scope, authorization
manifest.jsonl     SHA-256 artifact ledger
audit.jsonl        hash-chained audit ledger (started/final records)
workspace.db       snapshots, entities, relations, findings, timeline
raw/               content-addressed evidence
reports/           rendered reports
exports/           explicit secret exports (0600)
vault.bin          optional encrypted vault
```

### Case workspace (read-only investigation)

```powershell
adioe-workspace init .\case01 --kind case --profile investigate `
  --scope-domain lab.local --scope-host dc01.lab.local
```

### Engagement workspace (operate/emulate)

Authorization is **mandatory and bounded**. `--authorized-by`, `--reference`, `--valid-from` and
`--valid-until` are all required; `valid-until` must be after `valid-from`.

```powershell
adioe-workspace init .\eng01 --kind engagement --profile operate `
  --authorized-by "CISO" --reference "ENG-2026-01" `
  --valid-from 2026-12-01T00:00:00Z --valid-until 2026-12-31T23:59:59Z `
  --scope-domain lab.local --scope-host dc01.lab.local
```

Use `--profile lab` for local loopback fixtures. Lab loopback targets do not require an
engagement; every non-loopback mutation still requires a workspace scope and valid engagement
authorization.

### Verify and report

```powershell
adioe-workspace verify .\case01.adioe
adioe-workspace report .\case01.adioe --format md -o .\case01.adioe\reports\report.md
```

Report formats: Markdown, HTML, JSON, YAML (`yaml`/`yml`), and CSV. SARIF 2.1.0 is Post-1.0. Global flags (`--debug`, `--quiet`, `--no-color`, `--save-secrets`, `--fail-on`) are accepted by every binary. `--save-secrets` stores explicit secret exports in the AES-256-GCM/Argon2id `vault.bin` (v2 header) using a hidden terminal passphrase prompt (`x/term.ReadPassword`). Secret outputs produced by a single command are batched into one vault write and one passphrase prompt; for example, `adops shadowcred auth` stores the NT hash and optional ccache together. `--fail-on` exits 10 when a finding meets the threshold on `adforensics` `triage`/`audit`/`report`, `reghive triage`, `adsnap` `snapshot`/`audit`/`report`, `capscope pcap ingest`/`report`, and `workspace report`. Default capture output omits crackable Hashcat lines unless `--export-hashes` is passed.

---

## 3. Target authorization and scope

Live authorization is centralized in `internal/core/policy`:

1. **Profile check** — `investigate` read-only; `operate` requires engagement + bounded
   authorization + `--authorized`; destructive capabilities also require `--confirm`.
2. **Resolution** — `Gate.Authorize` resolves every A/AAAA record of each target.
3. **Address/exclusion check** — every resolved address is checked; an exclusion on any resolved
   address denies the request. CIDR-only scopes require every resolved address to be inside the
   scope.
4. **Port check** — when the workspace scope lists ports, the operation must provide an allowed
   port (for example SMB/RPC `--port`). Bare targets without a port are denied.
5. **Pinning** — approved endpoints carry a pinned `Addr`; wired callers must dial that address.

**Pinned paths:** all `netenum` SMB/RPC reads, all `winops` host commands (including coercion
callback validation), `adops`, `kerbops`, `adcsops`, relay/poison/decoy listener endpoints, and
`adsnap` plain LDAP/Kerberos LDAP (preserving the logical hostname for Kerberos SPN and NTLM
TargetName). Pinned endpoint lookups match the intended `(host, port)` exactly and fail closed
if that endpoint was not approved. `kerbops` always authorizes and pins its home KDC and every
explicit `--realm-kdc` host on TCP/88; when `-k/--kerberos` is used in `adsnap`, `netenum`,
`adops`, `adcsops`, or `winops`, the home KDC (port 88) and any explicit `--realm-kdc` hosts
(port 88) are likewise authorized, resolved, and dialed at pinned IP addresses while logical
hostnames remain in SPNs. If the workspace scope restricts ports, include `88` there for
Kerberos operations. `adops shadowcred auth` requires only the KDC endpoint on TCP/88 and does
not authorize an LDAP endpoint.

**Validated but not yet pinned:** verified LDAPS/StartTLS resolves and validates addresses at
authorization time but still dials by logical hostname because the vendored LDAP/TLS client derives
TLS `ServerName` from the dial host (documented DNS-rebinding residual pending upstream Manticore
support). Redirect/referral revalidation also remains backlog.

Packs may not call `net.Dial*` or `net.Listen*` directly; a boundary test enforces this.

### Credentials and Kerberos options

- Prefer `--password-env NAME` or `--password-stdin`, or `--password-prompt` for a hidden
  `x/term.ReadPassword` prompt, instead of passing `-p/--password` on the command line.
- `-k/--kerberos` uses a password, hash, AES key, keytab, ccache, or kirbi; with no explicit ticket
  source it falls back to `KRB5CCNAME` (file ccache). `--realm-kdc REALM=HOST` (repeatable) pins
  cross-realm KDC mappings and disables unpinned DNS SRV fallback. All requested home and
  cross-realm KDC hosts must be authorized on TCP/88 and are dialed at pinned addresses.
- PKINIT uses `--pkinit-cert`/`--pkinit-key` (or `adcsops pkinit --pfx`); explicit KDC trust is
  required: `--pkinit-ca <PEM>` (repeatable) or `--pkinit-kdc-cert <PEM>`. `--insecure-pkinit`
  skips KDC signature verification for lab use only.

### Dry-run vs live

`--dry-run` performs a lexical preview and writes an audit record. It performs **no DNS lookup and
no target I/O**. Live execution reauthorizes, resolves and pins endpoints.

---

## 4. Tool reference

### Investigate

| Binary | Main commands | Notes |
|---|---|---|
| `adioe-adforensics` | `triage <dir/files> -w <ws>`, `bootkey`, `sam`, `lsa secrets/cache`, `cache`, `ntds dump/attributes <ntds.dit>`, `keycred list`, `dpapi decrypt`, `audit`, `report`, `export-secrets` | Offline evidence; explicit secret export only; flags may precede or follow positionals; auto-discovery covers `ntds.dit`/`SYSTEM`/`SAM`/`SECURITY` (explicit `--system/--sam/--security/--ntds` supported) |
| `adioe-reghive` | `triage`, `ls`, `get`, `dump`, `search`, `recover`, `timeline`, `diff`, `from-reg`, `to-reg`, `edit set/delete/create`, `logs --log <file> [--out <hive>]` | Offline; edit writes only to a new copy; `--log` replays transaction logs on read commands |
| `adioe-adsnap` | `snapshot --dc`, `audit`, `acl check`, `acl paths`, `keycred list`, `adcs enumerate`, `adcs posture`, `replication`, `diff <wsA> <wsB>`, `report` | Read-only live LDAP; plain/Kerberos snapshots dial pinned addresses; snapshot options include `--include-acls`, `--include-keycred`, `--include-replication`, `--read-gmsa`, `--include-adcs`, `--http-enrollment-ca`, `--weak-cert-binding`, `--no-icpr-encryption` |
| `adioe-netenum` | `smb info, shares, sessions, stat, ls, get`; `rpc rpcdump, shares, sessions, termsessions, info, services, service, tasks, registry, eventlog, lsa, printers, dns, dhcp, dfs, vss, catalog` | Read-only; every target is resolved and pinned; actual port enforced; collection persistence to entities is partial |
| `adioe-capscope` | `pcap ingest`, `sessions`, `events`, `find`, `timeline`, `report` | Offline PCAP/PCAPNG analysis; report formats md/html/json/yaml/csv; `--fail-on` applies to ingest and report |

### Operate

| Binary | Main commands | Notes |
|---|---|---|
| `adioe-kerbops` | `gettgt`, `getst`, `asreproast`, `kerberoast`, `s4u2self`, `s4u2proxy`, `u2u`, `forward`, `proxy`, `forge golden/silver/diamond/sapphire`, `unpac`, `renew`, `validate` | Policy-gated; dry-run lexical only; home and `--realm-kdc` KDC endpoints pin TCP/88; supports `-k` (`KRB5CCNAME` fallback), FAST (`--fast`, `--fast-armor-ccache`), postdate/no-PAC, `--prefer-rc4`, PKINIT trust flags |
| `adioe-adops` | `dcsync`, `rbcd read/write/clear/exploit`, `shadowcred add/auth/list/remove`, `targeted-kerberoast`, `gmsa`, `acl grant/remove/exploit`, `backupkey`, `account local-admins/alias-members`, `export-secrets` | `shadowcred auth` needs only the KDC endpoint on TCP/88; `--save-secrets` batches its NT hash and optional ccache in one vault prompt; `rbcd clear`, `acl remove`, and `shadowcred remove` are destructive (`--confirm`); `shadowcred remove` also requires `--identifier` or explicit `--all`; `--prefer-rc4` defaults false |
| `adioe-adcsops` | `enum`, `posture`, `request`, `pkinit`, `chain` | Policy-gated; supports PKINIT PEM or `--pfx`/`--pfx-password`, explicit KDC trust (`--pkinit-ca`/`--pkinit-kdc-cert`/`--insecure-pkinit`), and ADCS posture flags (`--http-enrollment-ca`, `--weak-cert-binding`, `--no-icpr-encryption`) |
| `adioe-winops` | `exec`, `service create/start/stop/delete`, `task register/run/delete`, `reg set/create/delete`, `file put/rm/mv/mkdir`, `coerce`, `eventlog clear`, `rpc call`, `admin dns/dhcp/termsrv/printers/eventlog/catalog/rpc` | All host commands dial pinned endpoints; `exec --method scmr --cleanup` defaults true; `rpc call --transport smb/tcp` (`tcp` requires explicit `--port`; Kerberos over TCP uses packet-privacy authentication level); delete/rm/clear/rpc call are destructive |
| `adioe-relayops` | `poison`, `listen`, `relay` | `poison` requires explicit bind/spoof endpoints and `--name` allowlist; `--export-hashes` is default-off for `decoy`/`listen` and writes an atomic `0600` file for `relay` (`--hashcat-output`); `relay` is destructive (`--confirm`) with `--no-dedup`, `--service-name`, `--transport smb/rpc`; `--duration 0` waits for signal |

### Emulate

| Binary | Main commands | Notes |
|---|---|---|
| `adioe-decoy` | `serve --config`, `config validate` | Validates all enabled listener and spoof endpoints; LLMNR/NBNS configs require explicit bind addresses and non-empty name allowlists; SMB2 shares default to read-only; `--export-hashes` opts into crackable JSONL lines; `--duration 0` waits for signal |
| `adioe-scenarios` | `list`, `run`, `report` | Cleanup runs only for executed steps and runs after failures; destructive YAML steps (`confirm: true`) require flag-only CLI `--confirm`; reserved keys (`w`, `workspace`, `authorized`, `confirm`, `dry-run`) are rejected |

### Utilities

| Binary | Main commands | Notes |
|---|---|---|
| `adioe-ticketkit` | `inspect`, `convert`, `hash`, `gpp decrypt --stdin`, `decode <code>`, `decode spn`, `decode guid` | Offline; secrets are read via `--stdin` or a hidden terminal prompt, never positional arguments; `-w` enables `--save-secrets` vault writes on secret outputs |
| `adioe-workspace` | `init`, `info`, `verify`, `report` | `report` takes the workspace path as its argument; `verify` checks manifest hashes, audit chain, read-only SQLite integrity, foreign keys, finding evidence references, and symlink/escaping paths (exit 4 on tamper) |

---

## 5. Audit and secret behavior

- Operate commands append `started` before target effects and a final record on success/error;
  failure to write the started record aborts the operation. Callback panics are recovered into a final
  `result="panic"` record and exit 1; approved resolved endpoints are recorded in `pinned_endpoints`.
- Audit arguments are redacted for password/passphrase/secret/token/credential/hash/stub families,
  `*-key`, bootkey, masterkey, backup-key, cpassword, command and registry data; boolean switches are
  preserved and positional ticketkit secrets are masked.
- Credentials can be supplied with `--password-env`, `--password-stdin`, or `--password-prompt`
  (hidden terminal input) so they avoid process listings/history; `-p` still exists for compatibility.
- Findings and reports use metadata/fingerprints; KeyCredentialLink private material is rejected.
- Plain-TCP non-anonymous NTLM LDAP binds enable `SetNTLMSealing()`; plain-TCP Kerberos binds use
  Manticore's default SASL sealing.
- Explicit secret exports and sensitive outputs use shared atomic `0600` helpers (`0700` dirs) on
  POSIX; Windows requires NTFS ACLs. Workspace JSONL files are written under OS advisory locks with
  WAL-mode SQLite, single-pass SHA-256 ingest, and O(1) audit tail appends.
- `--save-secrets` is wired to vault v2 (`ADIOEV2`, AAD-authenticated bounded Argon2id parameters,
  v1 decrypt compatibility, atomic `0600` writes, key zeroing) for explicit secret-producing commands
  in `adforensics`, `adops`, `kerbops`, `adcsops`, and `ticketkit`; each command batches its entries
  into one vault write and one passphrase prompt (for example, `adops shadowcred auth` stores
  `nt_hash` and optional `ccache` together), and passphrases are prompted only via hidden terminal
  input and are never stored.
- Capture analysis uses Manticore SMB2/DCE-RPC/SPNEGO-NTLM/Kerberos decoders (including issued ticket
  enctypes for AS-REP/TGS-REP and UDP/88/464); decoy/listener Hashcat `5500`/`5600` lines are off by
  default and require `--export-hashes` (relay exports to an atomic `0600` file, default
  `<workspace>/exports/relay-hashes.txt`).

---

## 6. Known limitations

- Live AD/KDC/CA/SMB interoperability and relay/coercion/ADCS/PKINIT target flows require an
  authorized lab environment; release artifacts are signed by the maintainer before distribution.
- Pinned dialers cover `netenum`, `winops`, `adops`, `kerbops` (including home and `--realm-kdc`
  KDC endpoints), `adcsops`, relay/poison/decoy listeners, and `adsnap` plain/Kerberos LDAP.
  Verified LDAPS/StartTLS validates resolved addresses at authorization but still dials the
  logical hostname (documented DNS-rebinding residual pending upstream Manticore
  `SetTLSServerName`/`SetDialHost` support).
- Scope redirects/referrals and secondary bind addresses beyond explicit endpoints remain backlog.
- Workspace verification does not yet have a signed external checkpoint; audit suffix truncation
  or semantically valid database rewrites are not detected (Post-1.0).
- SARIF 2.1.0 reports, full incremental PCAP/PCAPNG streaming (`if_tsresol`/`if_tsoffset`),
  deeper live AD/ADCS producer fields, some activity-detection producers (ACT-004/005), Netenum
  entity persistence, and vendored ESE robustness remain open limitations; see
  [`SECURITY.md`](SECURITY.md) for the threat model and post-1.0 backlog.

---

## 7. Related documents

- [`README.md`](../README.md) — overview, quick start, layout
- [`COOKBOOK.md`](COOKBOOK.md) — copy-paste workflows
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — canonical design and decision log
- [`SECURITY.md`](SECURITY.md) — threat model and limitations
