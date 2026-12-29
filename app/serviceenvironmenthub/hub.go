package serviceenvironmenthub

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/tacenva/tacenva-services/app"

	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	tacvarsentity "github.com/tacenva/tacvars-core/entity"
	environmentcore "github.com/tacenva/tacvars-core/environment"
	servicecore "github.com/tacenva/tacvars-core/service"
)

type Hub struct {
	appDeps *app.Deps
	context *app.Context

	serviceCore     *servicecore.Service
	environmentCore *environmentcore.Service

	masterKey *string

	isWriter bool
}

func NewHub(
	appDeps *app.Deps,
	context *app.Context,
	serviceService *servicecore.Service,
	environmentService *environmentcore.Service,
	masterKey *string,
) *Hub {
	return &Hub{
		appDeps:         appDeps,
		context:         context,
		serviceCore:     serviceService,
		environmentCore: environmentService,
		masterKey:       masterKey,
		isWriter:        context.SelectedSot.Auth.Level.AllowsWrite(),
	}
}

func (h *Hub) AllAccessGroup(
	refresh bool,
) ([]tacenvaentity.AccessGroup, error) {
	return h.allAccessGroup(refresh)
}

func (h *Hub) ServiceList() ([]tacvarsentity.Service, bool, error) {
	return h.serviceList(h.isWriter)
}

func (h *Hub) EnvironmentList() ([]tacvarsentity.Environment, bool, error) {
	return h.environmentList(h.isWriter)
}

func (h *Hub) Sync() error {
	var wg sync.WaitGroup

	var serviceErr error
	var environmentErr error

	wg.Add(2)

	go func() {
		defer wg.Done()
		serviceErr = h.syncService(h.isWriter)
	}()

	go func() {
		defer wg.Done()
		environmentErr = h.syncEnvironment(h.isWriter)
	}()

	wg.Wait()

	return errors.Join(
		serviceErr,
		environmentErr,
	)
}

func (h *Hub) ForceResync() error {
	if h.context == nil {
		return errors.New("context is nil")
	}

	if !h.context.IsRemote {
		return errors.New("force resync is only available for remote nodes")
	}

	if h.context.SelectedSot == nil {
		return errors.New("selected source of truth is nil")
	}

	if !h.appDeps.Client.IsReachable(
		h.context.SelectedSot.Address,
	) {
		return errors.New("source of truth is unreachable")
	}

	serviceDir := h.appDeps.Config.ServiceDir(
		&h.context.SelectedSot.ID,
	)

	entries, err := os.ReadDir(serviceDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf(
			"failed to read replica service directory: %w",
			err,
		)
	}

	for _, entry := range entries {
		path := filepath.Join(serviceDir, entry.Name())

		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf(
				"failed to remove replica service data %q: %w",
				entry.Name(),
				err,
			)
		}
	}

	if err := os.MkdirAll(serviceDir, 0700); err != nil {
		return fmt.Errorf("failed to recreate replica service directory: %w", err)
	}

	if err := h.resetServiceSync(); err != nil {
		return fmt.Errorf("reset service sync: %w", err)
	}

	if err := h.resetEnvironmentSync(); err != nil {
		return fmt.Errorf("reset environment sync: %w", err)
	}

	if err := h.environmentCore.Replica.SetConfig(
		serviceDir,
		*h.masterKey,
	); err != nil {
		return err
	}

	if err := h.serviceCore.Replica.SetConfig(
		serviceDir,
		*h.masterKey,
	); err != nil {
		return err
	}

	return h.Sync()
}
