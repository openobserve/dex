//go:build cgo

package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/sql"
)

// TestRefreshTokenSQLiteNoDeadlock refreshes a token whose connector data lives
// on the offline session, with sessions off, against SQLite storage. SQLite
// allows a single connection, so any storage read issued while the refresh
// token's update transaction is open waits on that transaction forever.
func TestRefreshTokenSQLiteNoDeadlock(t *testing.T) {
	logger := newLogger(t)
	store, err := (&sql.SQLite3{File: filepath.Join(t.TempDir(), "dex.db")}).Open(logger)
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })

	httpServer, s := newTestServer(t, func(c *Config) {
		c.Storage = store
		c.SessionConfig = nil
	})
	defer httpServer.Close()

	ctx := t.Context()
	mockRefreshTokenTestStorage(t, s.storage, false)

	// Current tokens carry no connector data; the refresh reads it from the
	// offline session instead.
	require.NoError(t, s.storage.UpdateRefreshToken(ctx, "test", func(old storage.RefreshToken) (storage.RefreshToken, error) {
		old.ConnectorData = nil
		return old, nil
	}))
	require.NoError(t, s.storage.UpdateOfflineSessions(ctx, "1", "test", func(old storage.OfflineSessions) (storage.OfflineSessions, error) {
		old.ConnectorData = []byte(`{"some":"data"}`)
		return old, nil
	}))

	tokenData, err := internal.Marshal(&internal.RefreshToken{RefreshId: "test", Token: "bar"})
	require.NoError(t, err)

	u, err := url.Parse(s.issuerURL.String())
	require.NoError(t, err)
	u.Path = path.Join(u.Path, "/token")

	v := url.Values{}
	v.Add("grant_type", "refresh_token")
	v.Add("refresh_token", tokenData)

	req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test", "barfoo")

	rr := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeHTTP(rr, req)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("refresh grant deadlocked on SQLite storage")
	}

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
}
