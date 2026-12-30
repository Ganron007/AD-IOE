# AD-IOE User Guide

**Product:** AD-IOE (`ADIOE` — AD Investigate · Operate · Emulate)  
**Updated:** 2026-12-28  
**Status:** pre-release; live AD/KDC/CA/SMB validation still requires an authorized lab.

This guide describes installation, workspace setup, safety rules, target authorization, all 14
tools, and current validation limits. For recipe-style examples see [`COOKBOOK.md`](COOKBOOK.md).

---

## 1. Build and install

Requirements: Go 1.25 or newer; no C toolchain.

```powershell
cd C:\path\to\AD-IOE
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

Report formats: Markdown, HTML, JSON, YAML (`yaml`/`yml`), and CSV. SARIF 2.1.0 is Post-1.0. Global flags (`--debug`, `--quiet`, `--no-color`, `--save-secrets`, `--fail-on`) are accepted by every binary; `--save-secrets` stores explicit secret exports in the AES-256-GCM/Argon2id `vault.bin` (v2 header) using a hidden terminal passphrase prompt, and default capture output omits crackable Hashcat lines unless `--export-hashes` is passed.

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
TargetName).

**Validated but not yet pinned:** verified LDAPS/StartTLS resolves and validates addresses at
authorization time but still dials by logical hostname because the vendored LDAP/TLS client derives
TLS `ServerName` from the dial host (documented DNS-rebinding residual pending upstream Manticore
support). Redirect/referral revalidation also remains backlog.

Packs may not call `net.Dial*` or `net.Listen*` directly; a boundary test enforces this.

### Dry-run vs live

`--dry-run` performs a lexical preview and writes an audit record. It performs **no DNS lookup and
no target I/O**. Live execution reauthorizes, resolves and pins endpoints.

---

## 4. Tool reference

### Investigate

| Binary | Main commands | Notes |
|---|---|---|
| `adioe-adforensics` | `triage <dir/files> -w <ws>`, `bootkey`, `sam`, `lsa secrets/cache`, `cache`, `ntds dump/attributes <ntds.dit>`, `keycred list`, `dpapi decrypt`, `audit`, `report`, `export-secrets` | Offline evidence; explicit secret export only; flags may precede or follow positionals |
| `adioe-reghive` | `ls`, `get`, `dump`, `search`, `recover`, `triage`, `timeline`, `diff`, `from-reg`, `to-reg`, `edit`, `logs` | Offline; edit writes only to a new copy |
| `adioe-adsnap` | `snapshot --dc`, `audit`, `acl check`, `acl paths`, `keycred list`, `adcs enumerate`, `adcs posture`, `replication`, `diff <wsA> <wsB>`, `report` | Read-only live LDAP; plain/Kerberos snapshots dial pinned addresses |
| `adioe-netenum` | `smb info, shares, sessions, stat, ls, get`; `rpc rpcdump, shares, sessions, termsessions, info, services, service, tasks, registry, eventlog, lsa, printers, dns, dhcp, dfs, vss, catalog` | Read-only; every target is resolved and pinned; actual port enforced |
| `adioe-capscope` | `pcap ingest`, `sessions`, `events`, `find`, `timeline`, `report` | Offline PCAP/PCAPNG analysis |

### Operate

| Binary | Main commands | Notes |
|---|---|---|
| `adioe-kerbops` | `gettgt`, `getst`, `asreproast`, `kerberoast`, `s4u2self`, `s4u2proxy`, `u2u`, `forward`, `forge`, `unpac`, `renew`, `validate` | Policy-gated; dry-run lexical only |
| `adioe-adops` | `dcsync`, `rbcd read/write/clear/exploit`, `shadowcred add/auth/list/remove`, `targeted-kerberoast`, `gmsa`, `acl grant/remove/exploit`, `backupkey`, `account`, `export-secrets` | `shadowcred remove` requires `--identifier` or explicit `--all`, plus `--confirm` |
| `adioe-adcsops` | `enum`, `posture`, `request`, `pkinit`, `chain` | Policy-gated; ADCS evidence depth still evolving |
| `adioe-winops` | `exec`, `service`, `task`, `reg`, `file`, `coerce`, `eventlog clear`, `rpc call`, `admin dns/dhcp/termsrv/printers/eventlog/catalog/rpc` | All host commands dial pinned endpoints; raw RPC is destructive |
| `adioe-relayops` | `poison`, `listen`, `relay` | Relay/raw RPC are destructive; listener/target endpoints validated; `--duration 0` waits for signal |

### Emulate

| Binary | Main commands | Notes |
|---|---|---|
| `adioe-decoy` | `serve --config`, `config validate` | Validates all enabled listener and spoof endpoints; SMB2 shares default to read-only |
| `adioe-scenarios` | `list`, `run`, `report` | Cleanup runs only for executed steps; destructive YAML steps (`confirm: true`) require flag-only CLI `--confirm`; reserved keys are rejected |

### Utilities

| Binary | Main commands | Notes |
|---|---|---|
| `adioe-ticketkit` | `inspect`, `convert`, `hash`, `gpp decrypt`, `decode` | Offline; secrets are read via `--stdin` or a hidden terminal prompt, never positional arguments |
| `adioe-workspace` | `init`, `info`, `verify`, `report` | `report` takes the workspace path as its argument |

---

## 5. Audit and secret behavior

- Operate commands append `started` before target effects and a final record on success/error;
  failure to write the started record aborts the operation.
- Audit arguments are redacted for password/passphrase/secret/token/credential/hash/stub families,
  `*-key`, bootkey, masterkey, backup-key, cpassword, command and registry data.
- Findings and reports use metadata/fingerprints; KeyCredentialLink private material is rejected.
- Plain-TCP non-anonymous NTLM LDAP binds enable `SetNTLMSealing()`; plain-TCP Kerberos binds use
  Manticore's default SASL sealing.
- Explicit secret exports and sensitive outputs use shared atomic `0600` helpers (`0700` dirs) on
  POSIX; Windows requires NTFS ACLs.
- `--save-secrets` is wired to vault v2 (`ADIOEV2`, AAD-authenticated Argon2id parameters, v1 decrypt
  compatibility, atomic `0600` writes) for explicit secret-producing commands; passphrases are prompted
  only via hidden terminal input and are never stored.
- Capture analysis uses Manticore SMB2/DCE-RPC/SPNEGO-NTLM/Kerberos decoders; decoy/listener Hashcat
  `5500`/`5600` lines are off by default and require `--export-hashes` (relay exports to an atomic
  `0600` file).

---

## 6. Known limitations

- Live AD/KDC/CA/SMB interoperability and relay target success await authorized lab validation.
- Pinned dialers cover `netenum`, `winops`, `adops`, `kerbops`, `adcsops`, relay/poison/decoy
  listeners, and `adsnap` plain/Kerberos LDAP. Verified LDAPS/StartTLS validates resolved addresses
  at authorization but still dials the logical hostname (documented DNS-rebinding residual pending
  upstream Manticore support).
- Scope redirects/referrals and secondary bind addresses beyond explicit endpoints remain backlog.
- Workspace verification does not yet have a signed external checkpoint; audit suffix truncation
  or semantically valid database rewrites are not detected.
- SARIF 2.1.0 reports, full incremental capture streaming, deeper ADCS/AD producer fields, some
  activity-detection producers, and vendored ESE hardening remain open limitations; see
  [`SECURITY.md`](SECURITY.md) for the current hardening and post-1.0 backlog.

---

## 7. Related documents

- [`README.md`](../README.md) — overview, quick start, layout
- [`COOKBOOK.md`](COOKBOOK.md) — copy-paste workflows
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — canonical design and decision log
- [`SECURITY.md`](SECURITY.md) — threat model and limitations
