package migrations

import (
	"context"
	"errors"
	"time"

	"github.com/uptrace/bun"
)

type image0006 struct {
	bun.BaseModel `bun:"table:images"`
	ID            string    `bun:"id,pk"`
	UserID        string    `bun:"user_id,notnull"`
	Mime          string    `bun:"mime,notnull"`
	Data          []byte    `bun:"data"`
	ExpiresAt     time.Time `bun:"expires_at,notnull"`
}

// An image is held for minutes, for Google to fetch once into a Doc or a slide.
func init() {
	Migrations.MustRegister(InTx(func(ctx context.Context, db bun.IDB) error {
		_, err := db.NewCreateTable().Model((*image0006)(nil)).ForeignKey(cascadeUser).Exec(ctx)
		return err
	}), func(context.Context, *bun.DB) error { return errors.New("0006_images cannot be undone") })
}
