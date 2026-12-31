// Package migrations holds the SQL migrations of the application schema.
package migrations

import "embed"

// Files are the migrations, named version_description.sql.
//
//go:embed *.sql
var Files embed.FS
