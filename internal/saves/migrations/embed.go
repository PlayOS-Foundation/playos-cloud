// SPDX-License-Identifier: AGPL-3.0-only

// Package migrations embeds the saves service SQL migrations.
package migrations

import "embed"

//go:embed *.sql
var Files embed.FS
