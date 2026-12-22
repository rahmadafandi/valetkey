package migrations

import (
	"context"
	"errors"

	"github.com/uptrace/bun"
)

// A webhook belongs to a token, not to a user: the per-user table of the
// migration before this one was live for an hour and is dropped unread.
func init() {
	Migrations.MustRegister(InTx(func(ctx context.Context, db bun.IDB) error {
		for _, q := range []string{
			"ALTER TABLE personal_tokens ADD COLUMN webhook_url TEXT NOT NULL DEFAULT ''",
			"ALTER TABLE personal_tokens ADD COLUMN webhook_secret BYTEA",
			"DROP TABLE webhooks",
		} {
			if _, err := db.NewRaw(q).Exec(ctx); err != nil {
				return err
			}
		}
		return nil
	}), func(context.Context, *bun.DB) error { return errors.New("0005_token_webhooks cannot be undone") })
}
