package main

import (
	"fmt"
	"log/slog"
	"os"
	"slices"

	"github.com/dexidp/dex/storage"
)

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
