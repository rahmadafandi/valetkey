package store

import (
	"context"
	"errors"
	"time"

	"github.com/uptrace/bun"
)

// ErrTooMany means a user already holds as many of something as they may.
var ErrTooMany = errors.New("too many")

// image is a picture held for minutes at an address nobody can guess, so that
// a service which only takes pictures by URL can fetch it.
type image struct {
	bun.BaseModel `bun:"table:images"`
	ID            string    `bun:"id,pk"`
	UserID        string    `bun:"user_id"`
	Mime          string    `bun:"mime"`
	Data          []byte    `bun:"data"` // nil until it is uploaded
	ExpiresAt     time.Time `bun:"expires_at"`
}

// CreateImage opens an address that takes one upload and ends after ttl. It
// clears every ended image first, and answers ErrTooMany when the user already
// holds max live ones.
func (s *Store) CreateImage(ctx context.Context, userID string, ttl time.Duration, max int) (string, error) {
	t := now()
	if _, err := s.db.NewDelete().Model((*image)(nil)).Where("expires_at <= ?", t).Exec(ctx); err != nil {
		return "", err
	}
	n, err := s.db.NewSelect().Model((*image)(nil)).Where("user_id = ?", userID).Count(ctx)
	if err != nil {
		return "", err
	}
	if int(n) >= max {
		return "", ErrTooMany
	}
	img := image{ID: newID(), UserID: userID, ExpiresAt: t.Add(ttl)}
	_, err = s.db.NewInsert().Model(&img).Exec(ctx)
	return img.ID, err
}

// PutImage stores the one upload an address takes. ErrNotFound means the
// address is unknown, has ended, or already holds its picture.
func (s *Store) PutImage(ctx context.Context, id, mime string, data []byte) error {
	return notFound(deleteOne(s.db.NewUpdate().Model((*image)(nil)).Set("mime = ?", mime).Set("data = ?", data).
		Where("id = ? AND data IS NULL AND expires_at > ?", id, now()).Exec(ctx)))
}

// GetImage returns an uploaded picture until its address ends.
func (s *Store) GetImage(ctx context.Context, id string) (mime string, data []byte, err error) {
	var img image
	err = s.db.NewSelect().Model(&img).Where("id = ? AND data IS NOT NULL AND expires_at > ?", id, now()).Scan(ctx)
	return img.Mime, img.Data, notFound(err)
}
