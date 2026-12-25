// Package migrations embeds the leaderboards service SQL migrations.
package migrations

import "embed"

// Files holds the migration SQL files in sorted filename order.
//
//go:embed *.sql
var Files embed.FS
