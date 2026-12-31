package migrations

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Until #65 Atlas applied the migrations. It kept its history in the schema of
// the URL, or in a schema of its own when the URL named none.
const (
	atlasTable       = "atlas_schema_revisions"
	atlasSchemaTable = "atlas_schema_revisions.atlas_schema_revisions"
)

// The revision type of a baseline: everything up to it counts as applied.
const atlasBaseline = 1

// ErrHistory means that the database cannot be migrated as it is. Nothing was
// changed.
var ErrHistory = errors.New("unusable migration history")

// atlasHistory returns the versions Atlas applied. They are the first ones of
// the known migrations, or the history is refused.
func atlasHistory(ctx context.Context, db querier, known []int64) ([]int64, error) {
	table, err := findAtlasTable(ctx, db)
	if err != nil {
		return nil, err
	}

	applied := map[int64]bool{}

	if table != "" {
		if err := readAtlas(ctx, db, table, known, applied); err != nil {
			return nil, err
		}
	}

	if len(applied) == 0 {
		// The first migration creates the workspaces.
		found, err := exists(ctx, db, "workspaces")
		if err == nil && found {
			err = fmt.Errorf("%w: the schema has tables but no history", ErrHistory)
		}

		return nil, err
	}

	result := make([]int64, 0, len(applied))

	for _, version := range known {
		if !applied[version] {
			break
		}

		result = append(result, version)
	}

	if len(result) != len(applied) {
		return nil, fmt.Errorf("%w: Atlas skipped a migration", ErrHistory)
	}

	return result, nil
}

func findAtlasTable(ctx context.Context, db querier) (string, error) {
	found, err := exists(ctx, db, atlasTable)
	if err != nil || found {
		return atlasTable, err
	}

	// The schema of its own belongs to what Atlas found in public.
	var public bool
	if err := db.QueryRowContext(ctx, "SELECT current_schema() = 'public'").Scan(&public); err != nil || !public {
		return "", err
	}

	found, err = exists(ctx, db, atlasSchemaTable)
	if err != nil || !found {
		return "", err
	}

	return atlasSchemaTable, nil
}

func readAtlas(ctx context.Context, db querier, table string, known []int64, applied map[int64]bool) (err error) {
	// The table is one of the two constants.
	rows, err := db.QueryContext(ctx,
		"SELECT version, type, applied = total AND coalesce(error, '') = '' FROM "+table)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()

	isKnown := make(map[int64]bool, len(known))
	for _, version := range known {
		isKnown[version] = true
	}

	for rows.Next() {
		var (
			name     string
			kind     int64
			complete bool
		)

		if err := rows.Scan(&name, &kind, &complete); err != nil {
			return err
		}

		// Atlas keeps its own settings under names with a dot.
		if strings.HasPrefix(name, ".") {
			continue
		}

		version, err := strconv.ParseInt(name, 10, 64)
		if err != nil || !isKnown[version] {
			return fmt.Errorf("%w: migration %q is unknown to this version", ErrHistory, name)
		}

		if !complete {
			return fmt.Errorf("%w: migration %s was not applied completely", ErrHistory, name)
		}

		applied[version] = true

		if kind&atlasBaseline != 0 {
			for _, earlier := range known {
				if earlier <= version {
					applied[earlier] = true
				}
			}
		}
	}

	return rows.Err()
}
