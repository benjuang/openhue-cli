package openhue

import (
	"context"
	"errors"
	"fmt"
	"github.com/openhue/openhue-go"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"net/http"
	"openhue-cli/util/logger"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// CommandsWithNoConfig contains the list of commands that don't require the configuration to exist
var CommandsWithNoConfig = []string{"setup", "config", "help", "discover", "auth", "version", "completion"}
var configPath string

func init() {

	// If the $XDG_CONFIG_HOME env var is set, use it instead of the home user home dir
	xdgConfigHome := os.Getenv("XDG_CONFIG_HOME")
	if len(xdgConfigHome) > 0 {
		configPath = filepath.Join(xdgConfigHome, "openhue")
	} else {
		// Find home directory.
		home, err := os.UserHomeDir()
		cobra.CheckErr(err)
		configPath = filepath.Join(home, ".openhue")
	}

	if err := os.MkdirAll(configPath, os.ModePerm); err != nil {
		fmt.Fprintf(os.Stderr, "Error creating config directory %s: %v\n", configPath, err)
		os.Exit(1)
	}
}

type Config struct {
	// The IP of the Philips HUE Bridge
	Bridge string
	// The HUE Application Key
	Key string
	// The ID of the Philips HUE Bridge (the common name of its certificate). Connections to a bridge whose
	// certificate carries another ID are refused. Learned from the first verified connection when not set.
	BridgeID string
	LogLevel string
}

func (c *Config) GetConfigFile() string {
	return filepath.Join(configPath, "config.yaml")
}

func (c *Config) Load() {
	viper.SetConfigFile(c.GetConfigFile())

	// When trying to run CLI without configuration
	configDoesNotExist := viper.ReadInConfig() != nil
	if configDoesNotExist && len(os.Args) > 1 && !slices.Contains(CommandsWithNoConfig, os.Args[1]) {
		fmt.Println("\nopenhue-cli not configured yet, please run the 'setup' command")
		os.Exit(0)
	}

	c.Bridge = viper.GetString("Bridge")
	c.Key = viper.GetString("Key")
	c.BridgeID = viper.GetString("bridge_id")
	c.LogLevel = viper.GetString("log_level")
	logger.Init(filepath.Join(configPath, "openhue.log"), c.LogLevel)
}

func (c *Config) Save() (string, error) {

	if len(c.Bridge) == 0 {
		return "", errors.New("'bridge' value not set in config")
	}

	if len(c.Key) == 0 {
		return "", errors.New("'key' value not set in config")
	}

	viper.Set("Bridge", c.Bridge)
	viper.Set("Key", c.Key)
	viper.Set("bridge_id", c.BridgeID)

	err := viper.SafeWriteConfig()
	if err != nil {
		return c.GetConfigFile(), viper.WriteConfig()
	}

	return c.GetConfigFile(), nil
}

// bridgeIDMu guards Config.BridgeID, which TLS handshakes running in parallel read and may set.
var bridgeIDMu sync.Mutex

// checkOrPinBridgeID accepts a bridge ID presented by a certificate already verified against the Hue root CAs.
// It must match the configured BridgeID. When none is configured yet (configurations written before bridge IDs
// were recorded, or a client without a saved configuration), the first ID seen is pinned for the rest of the run,
// and saved when the configuration is complete.
func (c *Config) checkOrPinBridgeID(id string) error {
	if id == "" {
		return errors.New("the Hue Bridge certificate has no bridge ID")
	}
	bridgeIDMu.Lock()
	defer bridgeIDMu.Unlock()
	if c.BridgeID != "" {
		if !strings.EqualFold(id, c.BridgeID) {
			return errBridgeMismatch(id, c.BridgeID)
		}
		return nil
	}
	c.BridgeID = id
	if c.Bridge == "" || c.Key == "" {
		return nil
	}
	if _, err := c.Save(); err != nil {
		log.Warnf("Unable to save the Hue Bridge ID %s in the configuration: %v", id, err)
		return nil
	}
	log.Infof("Pinned the Hue Bridge ID %s in the configuration", id)
	return nil
}

// NewOpenHueClient Creates a new NewClientWithResponses for a given server and hueApplicationKey.
// The connection is verified as described in NewBridgeHTTPClient.
func (c *Config) NewOpenHueClient() *openhue.ClientWithResponses {
	apiKeyAuth := func(ctx context.Context, req *http.Request) error {
		req.Header.Set("hue-application-key", c.Key)
		return nil
	}

	httpClient, err := c.NewBridgeHTTPClient()
	cobra.CheckErr(err)

	client, err := openhue.NewClientWithResponses(
		"https://"+c.Bridge,
		openhue.WithHTTPClient(httpClient),
		openhue.WithRequestEditorFn(apiKeyAuth),
	)
	cobra.CheckErr(err)

	return client
}

// NewOpenHueClientNoAuth Creates a new NewClientWithResponses for a given server and no application Key.
// The certificate chain is verified against the Hue root CAs; no bridge ID is enforced.
func NewOpenHueClientNoAuth(ip string) *openhue.ClientWithResponses {
	c := &Config{Bridge: ip}
	httpClient, err := c.NewBridgeHTTPClient()
	cobra.CheckErr(err)

	client, err := openhue.NewClientWithResponses(
		"https://"+ip,
		openhue.WithHTTPClient(httpClient),
	)
	cobra.CheckErr(err)

	return client
}
