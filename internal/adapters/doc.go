// Package adapters is the boundary layer between ADIOE and Manticore.
//
// Only packages under internal/adapters may import
// github.com/TheManticoreProject/Manticore/... or its companion
// github.com/TheManticoreProject/winacl. Adapters translate Manticore types
// and results into ADIOE's provider-independent model types; Manticore types
// must not leak into internal/core or internal/packs.
//
// The upstream Manticore source lives at third_party/manticore and is treated
// as read-only; ADIOE never edits it.
package adapters
