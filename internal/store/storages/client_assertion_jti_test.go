package storages

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/ory/fosite"
	"github.com/sirupsen/logrus"
)

func TestSQLiteClientAssertionJWTValidSemantics(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, err = db.Exec(`CREATE TABLE client_assertion_jwt (
		jti TEXT PRIMARY KEY,
		expires_at DATETIME NOT NULL
	)`)
	if err != nil {
		t.Fatal(err)
	}

	store := &SQLiteStore{db: db, logger: logrus.New()}
	ctx := context.Background()
	jti := "fresh-jti"

	// Unused jti must be allowed (nil).
	if err := store.ClientAssertionJWTValid(ctx, jti); err != nil {
		t.Fatalf("unused jti should be valid, got %v", err)
	}

	if err := store.SetClientAssertionJWT(ctx, jti, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Used jti must be rejected.
	if err := store.ClientAssertionJWTValid(ctx, jti); err == nil {
		t.Fatal("used jti should be rejected")
	} else if !fosite.ErrJTIKnown.Is(err) {
		t.Fatalf("expected ErrJTIKnown, got %v", err)
	}

	// Expired blacklist entry may be reused.
	if err := store.SetClientAssertionJWT(ctx, "expired-jti", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.ClientAssertionJWTValid(ctx, "expired-jti"); err != nil {
		t.Fatalf("expired jti should be reusable, got %v", err)
	}
}
