package main

import (
	"fmt"
	"log/slog"
	"os"
	"slices"

	"github.com/dexidp/dex/server"
	"github.com/dexidp/dex/storage"
)

// Captcha configures Cloudflare Turnstile on the sign-up and password-reset pages.
type Captcha struct {
	// SiteKey is the public Turnstile key rendered into the page; empty turns the captcha off.
	SiteKey string `json:"siteKey"`
	// SecretKey, or the env var SecretKeyEnv names, is the private key used to verify tokens.
	SecretKey    string `json:"secretKey"`
	SecretKeyEnv string `json:"secretKeyEnv"`
	// VerifyURL overrides Cloudflare's siteverify endpoint; https only (http allowed for localhost).
	VerifyURL string `json:"verifyURL"`
	// Hostnames are the hosts a token may be solved on; empty means the issuer's host.
	Hostnames []string `json:"hostnames"`
	// FailOpen lets sign-up and reset through when Cloudflare cannot be reached. Default false blocks them.
	FailOpen bool `json:"failOpen"`
}

// AuthRateLimits overrides the sign-up and password-reset limits per 15 minute window.
type AuthRateLimits struct {
	CodeSendPerIP    int `json:"codeSendPerIP"`
	CodeSendPerEmail int `json:"codeSendPerEmail"`
	SubmitPerIP      int `json:"submitPerIP"`
	SubmitPerEmail   int `json:"submitPerEmail"`
}

func (c Captcha) toServer() server.CaptchaConfig {
	return server.CaptchaConfig{SiteKey: c.SiteKey, SecretKey: c.SecretKey, VerifyURL: c.VerifyURL, Hostnames: c.Hostnames, FailOpen: c.FailOpen}
}

func (c AuthRateLimits) toServer() server.AuthRateLimits {
	return server.AuthRateLimits(c)
}

// resolveO2Config resolves the fork's env-backed settings and checks the ones that
// refer to static clients. It runs after the static client IDs are resolved.
func resolveO2Config(c *Config, logger *slog.Logger) error {
	if c.RegistrationTokenEnv != "" {
		c.RegistrationToken = os.Getenv(c.RegistrationTokenEnv)
		if c.RegistrationToken == "" {
			logger.Warn("config registrationTokenEnv is empty, client registration is open", "env", c.RegistrationTokenEnv)
		}
	}
	if c.RegistrationToken != "" {
		logger.Info("config client registration enabled with an initial access token")
	}

	if c.Captcha.SecretKeyEnv != "" {
		c.Captcha.SecretKey = os.Getenv(c.Captcha.SecretKeyEnv)
	}
	if c.Captcha.SiteKey != "" {
		if c.Captcha.SecretKey == "" {
			return fmt.Errorf("invalid config: captcha.siteKey is set but the captcha secret key is empty (secretKeyEnv %q)", c.Captcha.SecretKeyEnv)
		}
		logger.Info("config captcha enabled on sign-up and password reset", "provider", "turnstile", "fail_open", c.Captcha.FailOpen)
	}

	for _, id := range c.OAuth2.SkipApprovalForClients {
		if !slices.ContainsFunc(c.StaticClients, func(sc storage.Client) bool { return sc.ID == id }) {
			return fmt.Errorf("invalid config: oauth2.skipApprovalForClients lists %q, which is not a static client", id)
		}
	}
	if len(c.OAuth2.SkipApprovalForClients) > 0 {
		logger.Info("config skipping approval screen only for listed clients", "clients", c.OAuth2.SkipApprovalForClients)
	}
	return nil
}
