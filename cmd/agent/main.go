// Command opshub-agent runs on every managed server and keeps an outbound
// connection to opshub-server.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"opshub/internal/agent"
	"opshub/internal/agent/control"
	"opshub/internal/common/version"
)

const defaultConfig = "/etc/opshub/agent.json"

func usage() {
	fmt.Fprintf(os.Stderr, `opshub-agent %s

Usage:
  opshub-agent register --server URL --token TOKEN [--config PATH]
  opshub-agent run [--config PATH] [--trash-dir DIR]
  opshub-agent check-mariadb-backup --profile PATH
  opshub-agent backup-mariadb --profile PATH --password-fd 3
  opshub-agent verify-mariadb-backup --profile PATH --receipt PATH
  opshub-agent check-mariadb-restore-admission --source-profile PATH --receipt PATH --target-profile PATH
  opshub-agent check-compose-runtime --binary-sha256 SHA256 --daemon-id ID [--require-stable-peer]
  opshub-agent upgrade --url URL [--sha256 HEX] [--watchdog 30s]
  opshub-agent version
`, version.Version)
}

func main() {
	if len(os.Args) < 2 || strings.HasPrefix(os.Args[1], "-") {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "register":
		err = register(args)
	case "run":
		err = run(args)
	case "check-mariadb-backup":
		os.Exit(mariaDBBackupPreflight(args, os.Stdout))
	case "backup-mariadb":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := mariaDBBackup(ctx, args, os.Stdout)
		cancel()
		os.Exit(code)
	case "verify-mariadb-backup":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := mariaDBVerify(ctx, args, os.Stdout)
		cancel()
		os.Exit(code)
	case "check-mariadb-restore-admission":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := mariaDBRestoreAdmission(ctx, args, os.Stdout)
		cancel()
		os.Exit(code)
	case "check-compose-runtime":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := composeRuntimeCheck(ctx, args, os.Stdout)
		cancel()
		os.Exit(code)
	case "upgrade":
		err = runUpgrade(args)
	case "version":
		fmt.Println(version.Version, version.Commit)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadDialOptions(caCertPath string) (*agent.DialOptions, error) {
	if caCertPath == "" {
		return nil, nil
	}
	pemBytes, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read --ca-cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("parse --ca-cert: no certificates found")
	}
	return &agent.DialOptions{RootCAs: pool}, nil
}

func register(args []string) error {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	server := fs.String("server", "", "OpsHub server URL, e.g. https://ops.example.com")
	token := fs.String("token", "", "one-time enrollment token from the web UI")
	config := fs.String("config", defaultConfig, "where to save agent credentials")
	caCert := fs.String("ca-cert", "", "optional custom CA certificate PEM for verifying the OpsHub server")
	_ = fs.Parse(args)
	if *server == "" || *token == "" {
		return errors.New("--server and --token are required")
	}
	if _, err := os.Stat(*config); err == nil {
		return fmt.Errorf("%s already exists; this host is already registered (delete the file to re-register)", *config)
	}
	opts, err := loadDialOptions(*caCert)
	if err != nil {
		return err
	}
	cfg, err := agent.RegisterWithOptions(context.Background(), strings.TrimRight(*server, "/"), *token, opts)
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	if err := cfg.Save(*config); err != nil {
		return err
	}
	fmt.Printf("registered as %s, credentials saved to %s\n", cfg.AgentID, *config)
	return nil
}

func run(args []string) error {
	flags := flag.NewFlagSet("run", flag.ExitOnError)
	config := flags.String("config", defaultConfig, "agent credentials file (created by `register`)")
	caCert := flags.String("ca-cert", "", "optional custom CA certificate PEM for verifying the OpsHub server")
	trashDir := flags.String("trash-dir", os.Getenv("OPSHUB_TRASH_DIR"), "recycle-bin storage directory (default: OPSHUB_TRASH_DIR or /var/lib/opshub/trash)")
	disableIMDS := flags.Bool("disable-imds-probe", os.Getenv("OPSHUB_DISABLE_IMDS_PROBE") == "1", "disable cloud instance metadata public-IP discovery")
	_ = flags.Parse(args)

	cleanTrashDir, err := control.ValidateTrashDir(*trashDir)
	if err != nil {
		return fmt.Errorf("invalid --trash-dir: %w", err)
	}

	cfg, err := agent.LoadConfig(*config)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s not found; run `opshub-agent register` first", *config)
	} else if err != nil {
		return err
	}
	opts, err := loadDialOptions(*caCert)
	if err != nil {
		return err
	}
	if cleanTrashDir != "" || *disableIMDS {
		if opts == nil {
			opts = &agent.DialOptions{}
		}
		opts.TrashDir = cleanTrashDir
		opts.DisableIMDSProbe = *disableIMDS
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("opshub-agent starting", "version", version.Version, "server", cfg.Server, "mtls", cfg.HasMTLS(), "trash_dir", cleanTrashDir)
	return agent.NewWithOptions(cfg, opts, log).Run(ctx)
}
