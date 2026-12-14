package main

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/sql"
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

func TestResolveO2ConfigCaptcha(t *testing.T) {
	t.Setenv("DEX_TEST_TURNSTILE_SECRET", "secret-from-env")
	t.Setenv("DEX_TEST_TURNSTILE_EMPTY", "")

	c := Config{Captcha: Captcha{SiteKey: "site", SecretKeyEnv: "DEX_TEST_TURNSTILE_SECRET"}}
	require.NoError(t, resolveO2Config(&c, slog.New(slog.DiscardHandler)))
	require.Equal(t, "secret-from-env", c.Captcha.SecretKey)

	c = Config{Captcha: Captcha{SiteKey: "site", SecretKeyEnv: "DEX_TEST_TURNSTILE_EMPTY"}}
	require.ErrorContains(t, resolveO2Config(&c, slog.New(slog.DiscardHandler)), "captcha secret key is empty")

	c = Config{}
	require.NoError(t, resolveO2Config(&c, slog.New(slog.DiscardHandler)), "captcha stays off without a site key")
}

func TestValidateCaptchaVerifyURL(t *testing.T) {
	base := func(verifyURL string) Config {
		return Config{
			Issuer:  "http://127.0.0.1:5556/dex",
			Storage: Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
			Web:     Web{HTTP: "127.0.0.1:5556"},
			Captcha: Captcha{SiteKey: "site", SecretKey: "secret", VerifyURL: verifyURL},
		}
	}
	require.NoError(t, base("").Validate())
	require.NoError(t, base("https://challenges.cloudflare.com/turnstile/v0/siteverify").Validate())
	require.ErrorContains(t, base("http://10.0.0.5/siteverify").Validate(), "must use https")
}
