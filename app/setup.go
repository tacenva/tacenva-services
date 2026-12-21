package app

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/tacenva/database"
	corebackup "github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacenva-core/config"
	"github.com/tacenva/tacenva-services/api"
	"github.com/tacenva/tacenva-services/app/server"
	"github.com/tacenva/tacenva-services/internal/discovery"
	"github.com/tacenva/tacenva-services/internal/discovery/mdns"
	"github.com/tacenva/tacenva-services/internal/discovery/vpn"
	tacpassapp "github.com/tacenva/tacpass-core/app"
	tacvarsapp "github.com/tacenva/tacvars-core/app"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func Setup(dev bool) (*Deps, error) {
	cfg, err := config.LoadOrCreate(dev)
	if err != nil {
		return nil, err
	}

	// Apply pending restore before opening databases.
	if err := corebackup.ApplyPendingRestore(cfg.BaseDir); err != nil {
		return nil, fmt.Errorf(
			"apply pending restore: %w",
			err,
		)
	}

	appDB := database.New(cfg.BaseDir)

	coreDB, err := openSQLite(
		cfg.Path(config.AppDBFileName),
	)
	if err != nil {
		return nil, err
	}

	if _, err := coreDB.DB(); err != nil {
		return nil, fmt.Errorf(
			"get core database: %w",
			err,
		)
	}

	if err := tacpassapp.Migrate(coreDB); err != nil {
		return nil, err
	}

	if err := tacvarsapp.Migrate(coreDB); err != nil {
		return nil, err
	}

	backupDB, err := openSQLite(
		cfg.Path(config.BackupDBFileName),
	)
	if err != nil {
		return nil, err
	}

	if _, err := backupDB.DB(); err != nil {
		return nil, fmt.Errorf(
			"get backup database: %w",
			err,
		)
	}

	client := api.NewClient()

	serverService, err := setupDiscovery(cfg)
	if err != nil {
		return nil, err
	}

	deps := &Deps{
		Config:        cfg,
		AppDB:         appDB,
		CoreDB:        coreDB,
		BackupDB:      backupDB,
		Client:        client,
		ServerService: serverService,
	}

	return deps, nil
}

func openSQLite(path string) (*gorm.DB, error) {
	db, err := gorm.Open(
		sqlite.Open(path+"?_foreign_keys=on"),
		&gorm.Config{},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"open sqlite database: %w",
			err,
		)
	}

	return db, nil
}

func vpnInterfaceNames() []string {
	switch runtime.GOOS {
	case "linux":
		return []string{
			"tun0",
			"tun1",
			"tap0",
			"tap1",
			"wg0",
			"wg1",
			"tailscale0",
		}

	case "windows":
		return []string{
			"OpenVPN Connect DCO Adapter",
			"Ethernet",
			"WireGuard Tunnel",
			"Tailscale",
			"ZeroTier One",
		}

	case "darwin":
		names := []string{
			"tun0",
			"tap0",
		}

		for i := 0; i <= 15; i++ {
			names = append(names, "utun"+strconv.Itoa(i))
		}

		return names
	}

	return nil
}

func setupDiscovery(cfg *config.Config) (*server.Service, error) {
	cachePath := filepath.Join(
		cfg.BaseDir,
		"discovery.json",
	)

	cache, err := discovery.Load(cachePath)
	if err != nil {
		return nil, fmt.Errorf(
			"load discovery cache: %w",
			err,
		)
	}

	discoverers := []discovery.Discoverer{
		mdns.NewDiscoverer(),
	}

	for _, name := range vpnInterfaceNames() {
		discoverers = append(
			discoverers,
			vpn.NewDiscoverer(name),
		)
	}

	manager := discovery.NewManager(
		cache,
		cachePath,
		discoverers...,
	)

	return server.NewService(manager), nil
}
