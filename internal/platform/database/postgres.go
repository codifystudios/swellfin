package database

import (
	"context"
	"database/sql"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	_ "github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/codify-studios/swellfin/internal/platform/database/ent"
)

type Store struct {
	Client *ent.Client
	db     *sql.DB
	orm    *gorm.DB
}

func Open(ctx context.Context, databaseURL string) (*Store, error) {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, err
	}

	return New(ctx, db)
}

// New wraps a pool of PostgreSQL connections. It closes the pool if the
// database cannot be reached, and the store closes it later.
func New(ctx context.Context, db *sql.DB) (*Store, error) {
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}

	// GORM shares the pool. It logs nothing: statements carry token hashes,
	// ciphertext and addresses. Services log the errors they get.
	orm, err := gorm.Open(postgres.New(postgres.Config{Conn: db}), &gorm.Config{
		Logger:                 gormlogger.Discard,
		DisableAutomaticPing:   true,
		SkipDefaultTransaction: true,
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	driver := entsql.OpenDB(dialect.Postgres, db)

	return &Store{
		Client: ent.NewClient(ent.Driver(driver)),
		db:     db,
		orm:    orm,
	}, nil
}

// ORM returns GORM on the store's pool, outside any transaction.
func (s *Store) ORM(ctx context.Context) *gorm.DB {
	return s.orm.WithContext(ctx)
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) Close() error {
	return s.Client.Close()
}

func (s *Store) SQLDB() *sql.DB {
	return s.db
}
