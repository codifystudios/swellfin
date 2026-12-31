// Package dbq reads and writes rows for test setup and assertions.
package dbq

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Get returns the row with the ID.
func Get[T any](ctx context.Context, db *gorm.DB, id uuid.UUID) (*T, error) {
	return Only[T](db.WithContext(ctx).Where("id = ?", id))
}

// Only returns the one row of the query and fails if there are more.
func Only[T any](query *gorm.DB) (*T, error) {
	rows, err := All[T](query.Limit(2))
	if err != nil {
		return nil, err
	}

	switch len(rows) {
	case 0:
		return nil, gorm.ErrRecordNotFound
	case 1:
		return rows[0], nil
	default:
		return nil, fmt.Errorf("more than one %T", rows[0])
	}
}

// All returns the rows of the query.
func All[T any](query *gorm.DB) ([]*T, error) {
	var rows []*T

	err := query.Find(&rows).Error

	return rows, err
}

// Count returns how many rows the query matches.
func Count[T any](query *gorm.DB) (int, error) {
	var count int64

	err := query.Model(new(T)).Count(&count).Error

	return int(count), err
}

// Exist reports whether the query matches a row.
func Exist[T any](query *gorm.DB) (bool, error) {
	count, err := Count[T](query)

	return count > 0, err
}

// Create inserts the row and returns it.
func Create[T any](ctx context.Context, db *gorm.DB, row *T) (*T, error) {
	if err := Insert(ctx, db, row); err != nil {
		return nil, err
	}

	return row, nil
}

// Insert inserts the row.
func Insert[T any](ctx context.Context, db *gorm.DB, row *T) error {
	return db.WithContext(ctx).Create(row).Error
}

// Update changes columns of the row with the ID and returns it as stored.
func Update[T any](ctx context.Context, db *gorm.DB, id uuid.UUID, columns map[string]any) (*T, error) {
	row := new(T)

	result := db.WithContext(ctx).Model(row).Clauses(clause.Returning{}).Where("id = ?", id).Updates(columns)
	if result.Error != nil {
		return nil, result.Error
	}

	if result.RowsAffected == 0 {
		return nil, gorm.ErrRecordNotFound
	}

	return row, nil
}

// Set is Update without the row.
func Set[T any](ctx context.Context, db *gorm.DB, id uuid.UUID, columns map[string]any) error {
	_, err := Update[T](ctx, db, id, columns)

	return err
}

// Delete removes the rows of the query and returns how many there were.
func Delete[T any](query *gorm.DB) (int, error) {
	result := query.Delete(new(T))

	return int(result.RowsAffected), result.Error
}

// DeleteByID removes the row with the ID, which has to exist.
func DeleteByID[T any](ctx context.Context, db *gorm.DB, id uuid.UUID) error {
	deleted, err := Delete[T](db.WithContext(ctx).Where("id = ?", id))
	if err == nil && deleted == 0 {
		return gorm.ErrRecordNotFound
	}

	return err
}
