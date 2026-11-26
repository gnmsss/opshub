package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"opshub/internal/agent/upgrade"
)

func runUpgrade(args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ExitOnError)
	downloadURL := fs.String("url", "", "agent binary download URL")
	checksumURL := fs.String("checksum-url", "", "optional .sha256 sidecar URL (default: <url>.sha256)")
	expectedSHA := fs.String("sha256", "", "optional expected 64-hex SHA-256 digest")
	binaryPath := fs.String("binary", "", "target agent binary path (default: current executable)")
	serviceName := fs.String("service", "opshub-agent", "systemd service name to restart")
	watchdog := fs.Duration("watchdog", upgrade.DefaultWatchdogTimeout, "health-check watchdog timeout before automatic rollback")
	_ = fs.Parse(args)

	if *downloadURL == "" {
		return errors.New("--url is required")
	}
	u := upgrade.NewUpgrader(*binaryPath)
	u.ServiceName = *serviceName
	if *watchdog > 0 {
		u.WatchdogTimeout = *watchdog
	}
	res, err := u.Upgrade(context.Background(), upgrade.Request{
		DownloadURL:    *downloadURL,
		ChecksumURL:    *checksumURL,
		ExpectedSHA256: *expectedSHA,
		ServiceName:    *serviceName,
	})
	if res != nil {
		enc, _ := json.Marshal(res)
		fmt.Println(string(enc))
	}
	return err
}

// Keep unused imports clean if needed.
var _ = os.Stdout
var _ = time.Second
