package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage/sql"
)

func TestRunKeysPurge(t *testing.T) {
	const head = "issuer: http://127.0.0.1:5556/dex\nweb:\n  http: 127.0.0.1:5556\n"
	dbFile := filepath.Join(t.TempDir(), "dex.db")
	tests := []struct {
		name    string
		config  string
		wantErr string
	}{
		{
			name:    "vault signer refused",
			config:  head + "storage:\n  type: sqlite3\n  config:\n    file: " + dbFile + "\nsigner:\n  type: vault\n  config:\n    addr: http://127.0.0.1:8200\n    token: t\n    keyName: k\n",
			wantErr: "only the local signer",
		},
		{
			name:    "memory storage refused",
			config:  head + "storage:\n  type: memory\n",
			wantErr: "needs persistent storage",
		},
		{
			name:   "sqlite storage purged",
			config: head + "storage:\n  type: sqlite3\n  config:\n    file: " + dbFile + "\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.config), 0o600))
			purge := func() string {
				var out bytes.Buffer
				err := runKeysPurge(context.Background(), path, &out)
				if tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
					return ""
				}
				require.NoError(t, err)
				return strings.TrimSpace(strings.TrimPrefix(out.String(), "signing keys purged; new signing key id "))
			}
			if purge() == "" {
				return
			}
			// A second purge must drop the first purge's key, not keep it for verification.
			kid := purge()

			s, err := (&sql.SQLite3{File: dbFile}).Open(slog.New(slog.DiscardHandler))
			require.NoError(t, err)
			defer s.Close()
			keys, err := s.GetKeys(context.Background())
			require.NoError(t, err)
			require.Equal(t, kid, keys.SigningKeyPub.KeyID)
			require.Empty(t, keys.VerificationKeys)
		})
	}
}
