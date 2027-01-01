<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/adioe-logo.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/adioe-logo-light.svg">
    <img src="assets/adioe-logo-light.svg" alt="AD-IOE — Active Directory: Investigate | Operate | Emulate" width="520">
  </picture>

  <p><strong>Active Directory security across the full engagement lifecycle.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.25%2B-00ADD8.svg?logo=go&amp;logoColor=white" alt="Go 1.25+">
    <img src="https://img.shields.io/badge/CGO-disabled-success.svg" alt="CGO disabled">
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg" alt="Platforms: Windows, Linux, macOS">
    <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT">
    <img src="https://img.shields.io/badge/lab%20validation-pending-yellow.svg" alt="Lab validation pending">
  </p>
</div>

> [!IMPORTANT]
> **Work in progress.** AD-IOE is under active development. Live AD/KDC/CA/SMB interoperability has not yet been validated in an authorized lab, and signed release artifacts are not yet published. Use only in authorized labs and engagements.

---

## Why AD-IOE

**AD-IOE** stands for **Active Directory — Investigate | Operate | Emulate**: a single suite that connects offline evidence analysis, policy-gated operations, and adversary emulation around one local workspace (`<name>.adioe/`), one normalized environment model, and one fail-closed policy gate.

Most Active Directory tools are isolated scripts, single-purpose attack utilities, or reporting layers with no shared evidence model. AD-IOE unifies all three pillars:

| Pillar | Guarantee | Capabilities |
|---|---|---|
| **Investigate** | *Read-only by construction.* | Parse offline evidence (NTDS, SAM, SECURITY, hives, PCAPs, DPAPI), capture live LDAP snapshots, and enumerate SMB/RPC hosts. Mutating adapter packages are not linked in. |
| **Operate** | *Policy-gated & audited.* | Run authorized Kerberos, AD, ADCS, host, and relay operations behind scope checks, bounded engagement authorization, flag-only `--confirm` gates, and a hash-chained audit trail. |
| **Emulate** | *Detection & telemetry validation.* | Stand up SMB/RPC/LLMNR/NBNS decoy sensors and execute YAML adversary scenarios through the shared operate capability registry to validate defenses. |

The design principle is simple: **Manticore does the bytes; AD-IOE does the meaning.** Protocol mechanics and format parsing stay behind `internal/adapters`; `internal/core` owns the model, rules, policy, workspace, and reporting.

---

## At a glance

| | |
|---|---|
| **Module** | `github.com/Ganron007/AD-IOE` (`go 1.25.0`, pure Go, `CGO_ENABLED=0`) |
| **Binaries** | 14 tools named `adioe-<tool>`, shipped in pillar bundles |
| **Workspace** | `<name>.adioe/` — manifest, hash-chained audit log, SQLite store, evidence, reports |
| **Rule catalog** | `AD-EXP-001–016`, `REG-PER-001–010`, `REG-REC-001`, `AD-PER-001–004`, `ADCS-001–009`, `ACT-001–009` |
| **Provider** | [Manticore](https://github.com/TheManticoreProject/Manticore) (MIT), pinned and vendored read-only |
| **License** | [MIT](LICENSE) |

---

## The suite

<table>
  <thead>
    <tr>
      <th align="left">Pillar</th>
      <th align="left">Binary</th>
      <th align="left">Purpose</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td rowspan="5" valign="top"><strong>Investigate</strong></td>
      <td><code>adioe-adforensics</code></td>
      <td>Offline AD/local secret &amp; exposure analysis: NTDS, SAM, LSA/cache, DPAPI, KeyCredentialLink, registry, reports</td>
    </tr>
    <tr>
      <td><code>adioe-reghive</code></td>
      <td>Registry workbench: browse, triage, recover deleted items, replay logs, diff, offline edit-to-copy</td>
    </tr>
    <tr>
      <td><code>adioe-adsnap</code></td>
      <td>Read-only LDAP snapshot &amp; AD audit: ACLs, delegation, RBCD, key credentials, ADCS posture, baseline diff</td>
    </tr>
    <tr>
      <td><code>adioe-netenum</code></td>
      <td>Read-only SMB/RPC host enumeration: shares, sessions, services, tasks, registry, event logs, LSA, printers, DNS/DHCP/DFS/VSS</td>
    </tr>
    <tr>
      <td><code>adioe-capscope</code></td>
      <td>PCAP/PCAPNG ingestion: TCP reassembly, SMB/RPC/Kerberos/NTLM/LLMNR/NBNS events, timelines, activity findings</td>
    </tr>
    <tr>
      <td rowspan="5" valign="top"><strong>Operate</strong></td>
      <td><code>adioe-kerbops</code></td>
      <td>Kerberos tradecraft: TGT/TGS, roasting, S4U, U2U, FAST, PKINIT, forging, UnPAC, renew/validate</td>
    </tr>
    <tr>
      <td><code>adioe-adops</code></td>
      <td>AD operations: DCSync, RBCD, shadow credentials, targeted Kerberoast, gMSA, ACL operations, backup key, SAMR, explicit export</td>
    </tr>
    <tr>
      <td><code>adioe-adcsops</code></td>
      <td>ADCS enumeration &amp; ESC posture, certificate request, PKINIT/PFX, request → TGT → UnPAC chain</td>
    </tr>
    <tr>
      <td><code>adioe-winops</code></td>
      <td>Host operations: remote exec, services, tasks, registry/SMB writes, coercion, event-log clear, raw RPC, admin wrappers</td>
    </tr>
    <tr>
      <td><code>adioe-relayops</code></td>
      <td>LLMNR/NBNS poisoning, NTLM capture listeners, SMB2 and DCE/RPC relay</td>
    </tr>
    <tr>
      <td rowspan="2" valign="top"><strong>Emulate</strong></td>
      <td><code>adioe-decoy</code></td>
      <td>SMB/RPC/LLMNR/NBNS decoy sensor with NTLM capture and JSONL/workspace events</td>
    </tr>
    <tr>
      <td><code>adioe-scenarios</code></td>
      <td>Scripted adversary scenarios over the operate registry for detection validation</td>
    </tr>
    <tr>
      <td rowspan="2" valign="top"><strong>Utility</strong></td>
      <td><code>adioe-ticketkit</code></td>
      <td>Offline ticket/cache/keytab inspection, hash helpers, GPP decryption, error-code decoding</td>
    </tr>
    <tr>
      <td><code>adioe-workspace</code></td>
      <td>Workspace init, info, verification, and combined reporting</td>
    </tr>
  </tbody>
</table>

Release bundles split cleanly by pillar: **`ADIOE-Investigate`**, **`ADIOE-Operate`**, **`ADIOE-Emulate`**, and **`ADIOE-Suite`**.

---

## Architecture

```mermaid
flowchart LR
    E["Evidence & live sources<br/>NTDS · SAM · SECURITY · hives · PCAP · LDAP · SMB/RPC"] --> A["Adapters<br/>Manticore / winacl boundary"]
    A --> C["Core<br/>model · rules · policy · workspace · report"]
    C --> I["Investigate"]
    C --> O["Operate"]
    C --> M["Emulate"]
    I --> W["Workspace: name.adioe"]
    O --> W
    M --> W
```

- `internal/core` has **zero** provider imports.
- Only `internal/adapters/...` may import Manticore or `winacl`.
- Investigator binaries link only read-side adapter surfaces (`smb/read`, `rpc/read`, `directory/read`, `kerberos/auth`, `kerberos/ticket`, `keycred`, base `acl`). Transitive investigator linkage is mechanically enforced by tests.
- Packs cannot call `net.Dial*` or `net.Listen*` directly.
- Boundary and IBM i exclusion rules are enforced automatically by unit tests.

---

## Quick start

Requires **Go 1.25+**. No C toolchain needed.

```powershell
# Build all 14 binaries
$env:CGO_ENABLED = '0'
go build -o .\bin\ .\cmd\...
$env:PATH = "$PWD\bin;$env:PATH"

# Create an investigation workspace
adioe-workspace init .\case01 --kind case --profile investigate --scope-host dc01.lab.local

# Offline forensics, registry, and capture analysis
adioe-adforensics triage .\evidence -w .\case01.adioe --format json
adioe-reghive triage .\SYSTEM -w .\case01.adioe
adioe-capscope pcap ingest .\capture.pcapng -w .\case01.adioe

# Read-only live enumeration (target must be in scope)
adioe-adsnap snapshot -w .\case01.adioe --dc dc01.lab.local --include-acls --include-adcs
adioe-netenum rpc rpcdump -w .\case01.adioe dc01.lab.local

# Reports support --format md|html|json|yaml|csv
adioe-workspace report .\case01.adioe --format html -o .\case01.adioe\reports\report.html
```

Operate and emulate tools require an **engagement** workspace, scoped targets, a bounded authorization window, and `--authorized`:

```powershell
adioe-workspace init .\eng01 --kind engagement --profile operate `
  --authorized-by "CISO" --reference ENG-001 `
  --valid-from 2026-12-20T00:00:00Z --valid-until 2027-01-20T00:00:00Z `
  --scope-host dc01.lab.local

# Policy-checked dry run (no DNS lookup, no network I/O)
# Prefer --password-env, --password-stdin, or the hidden --password-prompt over -p.
$env:LAB_PASSWORD = 'use-your-lab-secret'
adioe-kerbops gettgt -w .\eng01.adioe --authorized --dry-run `
  --dc dc01.lab.local -u alice --password-env LAB_PASSWORD -d lab.local
```

<details>
<summary><strong>Linux / macOS</strong></summary>

```bash
CGO_ENABLED=0 go build -o ./bin/ ./cmd/...
export PATH="$PWD/bin:$PATH"

adioe-workspace init ./case01 --kind case --profile investigate --scope-host dc01.lab.local
adioe-adforensics triage ./evidence -w ./case01.adioe --format yaml
adioe-workspace report ./case01.adioe --format md -o ./case01.adioe/reports/report.md

export LAB_PASSWORD='use-your-lab-secret'
adioe-workspace init ./eng01 --kind engagement --profile operate \
  --authorized-by "CISO" --reference ENG-001 \
  --valid-from 2026-12-20T00:00:00Z --valid-until 2027-01-20T00:00:00Z \
  --scope-host dc01.lab.local
adioe-kerbops gettgt -w ./eng01.adioe --authorized --dry-run \
  --dc dc01.lab.local -u alice --password-env LAB_PASSWORD -d lab.local
```

</details>

---

## Workspace & safety model

Every tool reads and writes the same local container:

```text
case01.adioe/
├── workspace.json     # Identity, kind, profile, scope, authorization
├── manifest.jsonl     # SHA-256 artifact ledger
├── audit.jsonl        # Hash-chained action ledger (started/final records)
├── workspace.db       # SQLite store: snapshots, entities, relations, findings, timeline
├── raw/               # Content-addressed ingested evidence
├── reports/           # Markdown / HTML / JSON / YAML / CSV reports
├── exports/           # Explicit secret exports (0600, never automatic)
└── vault.bin          # Optional ADIOEV2 Argon2id + AES-256-GCM secret vault
```

- **Read-only by construction** — investigator binaries link only read-side adapter packages; transitive linkage is checked by boundary tests.
- **Fail-closed policy** — engagement workspace, bounded authorization window, target scope, `--authorized`, and flag-only `--confirm` for destructive capabilities. `--dry-run` performs lexical policy evaluation and audit only, with no DNS or target I/O.
- **Resolved, pinned targets** — live authorization resolves A/AAAA records, applies exclusions to every address, enforces scoped ports, and pins exact `(host, port)` endpoints across `netenum`, `winops`, `adops`, `kerbops`, `adcsops`, relay/poison/decoy listeners, and `adsnap` plain/Kerberos LDAP. Kerberos operations authorize and pin TCP/88 KDC endpoints for the home KDC and any explicit `--realm-kdc` hosts; Kerberos raw RPC over TCP uses packet-privacy authentication. *(Verified LDAPS/StartTLS validates resolved addresses at authorization time but dials by logical hostname pending upstream Manticore pinning support.)*
- **Hash-chained audit trail** — a `started` record is committed before any target-side effect and finalized with duration, artifacts, and pinned endpoints on success/error/panic.
- **Secret hygiene** — no secrets in reports, manifests, or audit logs; private keys and exports use atomic `0600` helpers (`0700` dirs); KeyCredentialLink private material is rejected; `--save-secrets` uses the `ADIOEV2` vault (Argon2id + AES-256-GCM) with a hidden passphrase prompt and batches all entries for one invocation into a single vault write; Hashcat capture exports are default-off behind `--export-hashes`.
- **Offline unit tests** — default tests use synthetic fixtures and fake transports only; live tests are environment-gated.

The workspace is an evidence container, not an encrypted enclave. Protect it with OS permissions (NTFS ACLs on Windows). See [`docs/SECURITY.md`](docs/SECURITY.md) for the full threat model and known limitations.

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Canonical design: tool specs, layers, data model, policy, rule packs, Manticore utilization, and decision log |
| [`docs/USER-GUIDE.md`](docs/USER-GUIDE.md) | End-user guide: installation, workspaces, target authorization, tool reference, and known limits |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Threat model, trust boundaries, secret handling, and parser risks |
| [`docs/COOKBOOK.md`](docs/COOKBOOK.md) | Copy-paste workflows organized by tool |
| [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | Upstream license notices for Manticore and winacl |

---

## Repository layout

```text
AD-IOE/
├── assets/                  # Theme-aware SVG logos & app mark
├── cmd/                     # 14 thin adioe-* entry points
├── internal/
│   ├── adapters/            # Manticore/winacl boundary (read/write split)
│   ├── cli/                 # Shared flags, exit codes, redaction, output
│   ├── core/                # Model, policy, rules, workspace, report, vault
│   ├── packs/               # Investigate / operate / emulate / utility packs
│   └── testutil/            # Boundary & fixture helpers
├── docs/                    # Architecture, security, user guide, cookbook
├── examples/                # Example decoy configuration
├── scenario-lib/            # Built-in YAML scenarios
├── scripts/                 # Reproducible release packaging
├── third_party/manticore/   # Read-only vendored dependency
├── .github/workflows/       # CI and release workflows
├── LICENSE                  # MIT license
├── THIRD_PARTY_NOTICES.md   # Upstream license notices
└── go.mod / go.sum          # Go module definition
```

---

## Authorized use & license

AD-IOE is intended strictly for authorized security testing, incident response, labs, and engagements with explicit written authorization. Operate and emulate capabilities are mutating or destructive; you are responsible for scope, authorization, and impact. **IBM i / AS/400 is explicitly out of scope.**

Released under the [MIT License](LICENSE). Built on [Manticore](https://github.com/TheManticoreProject/Manticore) (MIT) and [winacl](https://github.com/TheManticoreProject/winacl) (MIT) — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
