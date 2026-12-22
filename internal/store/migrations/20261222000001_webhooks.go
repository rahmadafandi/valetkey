package migrations

import (
	"context"
	"errors"
	"time"

	"github.com/uptrace/bun"
)

type webhook0004 struct {
	bun.BaseModel `bun:"table:webhooks"`
	UserID        string    `bun:"user_id,pk"`
	URL           string    `bun:"url,notnull"`
	Secret        []byte    `bun:"secret,notnull"`
	CreatedAt     time.Time `bun:"created_at,notnull"`
}

func init() {
	Migrations.MustRegister(InTx(func(ctx context.Context, db bun.IDB) error {
		_, err := db.NewCreateTable().Model((*webhook0004)(nil)).ForeignKey(cascadeUser).Exec(ctx)
		return err
	}), func(context.Context, *bun.DB) error { return errors.New("0004_webhooks cannot be undone") })
}
