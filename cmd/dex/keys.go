package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/dexidp/dex/server/signer"
)

func commandKeys() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "Manage the signing keys in Dex storage",
	}
	cmd.AddCommand(commandKeysPurge())
	return cmd
}

func commandKeysPurge() *cobra.Command {
	var configPath string
	cmd := &cobra.Command{
		Use:   "purge --config <file>",
		Short: "Replace the signing key and drop every verification key",
		Long: "Writes a fresh signing key and removes every older verification key in one storage update.\n" +
			"Every ID and access token signed before the purge stops verifying. Only the local signer is supported.",
		Example: "dex keys purge --config config.yaml",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			return runKeysPurge(cmd.Context(), configPath, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "", "Dex config file, the same one dex serve reads")
	_ = cmd.MarkFlagRequired("config")
	return cmd
}

func runKeysPurge(ctx context.Context, path string, out io.Writer) error {
	c, err := loadConfig(path)
	if err != nil {
		return err
	}
	localConfig, err := purgeSignerConfig(c)
	if err != nil {
		return err
	}
	if c.Storage.Config == nil {
		return fmt.Errorf("no storage supplied in config file")
	}
	// Memory storage lives inside the serving process, so a purge from here would change nothing.
	if c.Storage.Type == "memory" {
		return fmt.Errorf("keys purge needs persistent storage, config has %q", c.Storage.Type)
	}
	logger, err := newLogger(c.Logger.Level, c.Logger.Format, c.Logger.ExcludeFields)
	if err != nil {
		return fmt.Errorf("invalid config: %v", err)
	}
	s, err := c.Storage.Config.Open(logger)
	if err != nil {
		return fmt.Errorf("failed to initialize storage: %v", err)
	}
	defer s.Close()

	kid, err := localConfig.Purge(ctx, s, func() time.Time { return time.Now().UTC() })
	if err != nil {
		return fmt.Errorf("failed to purge keys: %v", err)
	}
	fmt.Fprintf(out, "signing keys purged; new signing key id %s\n", kid)
	return nil
}

// purgeSignerConfig returns the local signer settings serve would use; any other signer is refused.
func purgeSignerConfig(c Config) (*signer.LocalConfig, error) {
	switch c.Signer.Type {
	case "local":
		localConfig, ok := c.Signer.Config.(*signer.LocalConfig)
		if !ok {
			return nil, fmt.Errorf("invalid local signer config")
		}
		return localConfig, nil
	case "":
		period := c.Expiry.SigningKeys
		if period == "" {
			period = "6h"
		}
		return &signer.LocalConfig{KeysRotationPeriod: period}, nil
	default:
		return nil, fmt.Errorf("keys purge supports only the local signer, config has signer type %q", c.Signer.Type)
	}
}
