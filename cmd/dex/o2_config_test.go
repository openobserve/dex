package main

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
)

func TestResolveO2Config(t *testing.T) {
	t.Setenv("DEX_TEST_REGISTRATION_TOKEN", "from-env")
	tests := []struct {
		name      string
		config    Config
		wantToken string
		wantErr   string
	}{
		{
			name:      "token read from its env var",
			config:    Config{RegistrationTokenEnv: "DEX_TEST_REGISTRATION_TOKEN"},
			wantToken: "from-env",
		},
		{
			name: "skip list naming a static client",
			config: Config{
				StaticClients: []storage.Client{{ID: "o2-client"}},
				OAuth2:        OAuth2{SkipApprovalForClients: []string{"o2-client"}},
			},
		},
		{
			name: "skip list naming an unknown client",
			config: Config{
				StaticClients: []storage.Client{{ID: "o2-client"}},
				OAuth2:        OAuth2{SkipApprovalForClients: []string{"o2-clinet"}},
			},
			wantErr: `skipApprovalForClients lists "o2-clinet"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := resolveO2Config(&tc.config, slog.New(slog.DiscardHandler))
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantToken, tc.config.RegistrationToken)
		})
	}
}
