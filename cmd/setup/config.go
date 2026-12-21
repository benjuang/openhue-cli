package setup

import (
	"time"

	"github.com/spf13/cobra"
	"openhue-cli/openhue"
)

const bridgeIDTimeout = 5 * time.Second

// pinBridgeID records the ID of the bridge in c, so that later connections only accept that bridge's certificate.
func pinBridgeID(io openhue.IOStreams, c *openhue.Config) {
	if err := c.PinBridgeID(bridgeIDTimeout); err != nil {
		io.ErrPrintln("[!!] Unable to verify the Hue Bridge certificate:", err.Error())
		io.ErrPrintln("     The bridge ID will be recorded on the first successful connection instead.")
		return
	}
	io.Printf("[OK] Verified the Hue Bridge certificate (bridge ID %s)\n", c.BridgeID)
}

const (
	docShortConfigure = `Manual openhue CLI setup`
	docLongConfigure  = `
The setup command must be run as a prerequisite for all resource related commands (controlling lights, rooms, scenes, etc.)

It allows to store your Philips Hue Bridge IP and application key in the configuration file (~/.openhue/config.yaml).`
)

type Options struct {
	bridge string
	key    string
}

// NewCmdConfigure creates the configure command
func NewCmdConfigure(io openhue.IOStreams) *cobra.Command {

	o := Options{}

	cmd := &cobra.Command{
		Use:     "config",
		GroupID: "config",
		Short:   docShortConfigure,
		Long:    docLongConfigure,
		Run: func(cmd *cobra.Command, args []string) {

			c := openhue.Config{
				Bridge: o.bridge,
				Key:    o.key,
			}
			pinBridgeID(io, &c)

			path, err := c.Save()
			cobra.CheckErr(err)
			io.Println("[OK] Configuration saved in file", path)
		},
	}

	cmd.Flags().StringVarP(&o.bridge, "bridge", "b", "", "The local IP of your Philips Hue Bridge (example '192.168.1.68')")
	_ = cmd.MarkFlagRequired("bridge")

	cmd.Flags().StringVarP(&o.key, "key", "k", "", "Your Hue Application Key")
	_ = cmd.MarkFlagRequired("key")

	return cmd
}
