# Third-Party Notices

AD-IOE (ADIOE) is built on the following open-source projects. The release
SBOM (`SBOM.spdx.json`) records the exact Go module graph for each build.

| Component | Purpose | License |
|---|---|---|
| [Manticore](https://github.com/TheManticoreProject/Manticore) | AD/Windows protocol parsers, Kerberos, LDAP, SMB, DCE/RPC, registry/ESE, name services | MIT (see `Manticore-LICENSE.txt` in release archives) |
| [winacl](https://github.com/TheManticoreProject/winacl) | Windows security descriptor / ACL types | MIT (see `winacl-LICENSE.txt` in release archives) |
| [modernc.org/sqlite](https://gitlab.com/cznic/sqlite) | Pure-Go SQLite store | BSD-3-Clause |
| [golang.org/x/crypto](https://github.com/golang/crypto) | Argon2id, MD4, PBKDF2 and cryptographic primitives | BSD-3-Clause |
| [golang.org/x/text](https://github.com/golang/text) | Text encodings and Unicode support | BSD-3-Clause |
| [gopkg.in/yaml.v3](https://github.com/go-yaml/yaml) | Decoy and scenario YAML configuration | MIT / Apache-2.0 |
| [software.sslmate.com/src/go-pkcs12](https://github.com/SSLMate/go-pkcs12) | PKCS#12/PFX decoding for PKINIT | BSD-3-Clause |

The vendored Manticore copy at `third_party/manticore/` is upstream code and is
never modified by AD-IOE. AD-IOE is distributed under the MIT License; see the
root `LICENSE` file. Full Manticore and winacl MIT license texts are retained
at `third_party/manticore/LICENSE` and `third_party/licenses/winacl-LICENSE.txt`
and copied into release archives.
