package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tacenva/tacenva-services/app"
	"github.com/tacenva/tacenva-services/app/sourceoftruth"

	"github.com/tacenva/tacenva-core/config"
	"github.com/tacenva/tacenva-core/genericerror"
	"github.com/tacenva/tacenva-core/util/keyring"
	"github.com/tacenva/tacvars-core/contract"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	operationsentity "github.com/tacenva/tacenva-services/entity"
	tacvarsentity "github.com/tacenva/tacvars-core/entity"
	servicecore "github.com/tacenva/tacvars-core/service"
)

var (
	ErrForbidden = errors.New("Forbidden")
)

type Service struct {
	appDeps *app.Deps
	context *app.Context

	serviceService *servicecore.Service
}

func NewService(
	appDeps *app.Deps,
	context *app.Context,
	serviceService *servicecore.Service,
	sotService *sourceoftruth.Service,
) *Service {
	return &Service{
		appDeps:        appDeps,
		context:        context,
		serviceService: serviceService,
	}
}

func (s *Service) List() ([]tacvarsentity.Service, bool, error) {
	var (
		serviceList []tacvarsentity.Service
		err         error
	)

	if !s.context.IsRemote {
		serviceList, err = s.serviceService.Sot.List(
			s.context.AuthorizedUser,
		)
		if err != nil {
			return nil, false, err
		}

		return serviceList, false, nil
	}

	// debug.LogJSON("selected sot", s.context.SelectedSot)

	serviceList, err = s.serviceService.Replica.List(
		s.context.SelectedSot.AccessGroup.ID,
	)
	if err != nil {
		return nil, false, err
	}

	if !s.appDeps.Client.IsReachable(
		s.context.SelectedSot.Address,
	) {
		return serviceList, false, nil
	}

	switch s.context.SelectedSot.SyncMode {
	case operationsentity.SyncModeAuto:
		err = s.SyncService()

		return serviceList, err != nil, err

	case operationsentity.SyncModeManual:
		lastChangeID, err := s.serviceService.GetSyncLatestChangeID(
			s.context.SelectedSot.ID,
		)
		if err != nil {
			return serviceList, false, err
		}

		replicaChangeMetadata, err := s.serviceService.Replica.GetChangeCount(
			s.context.SelectedSot.ID,
			lastChangeID,
		)
		if err != nil {
			return serviceList, false, err
		}

		if replicaChangeMetadata == nil {
			return serviceList, false, fmt.Errorf(
				"replica change count is nil",
			)
		}

		// sotChangeCount, err := s.appDeps.Client.GetServiceChangesCount(
		// 	s.context.SelectedSot.Address,
		// 	lastChangeID,
		// )
		// if err != nil {
		// 	return serviceList, false, err
		// }

		// needSync := (replicaChangeMetadata.Count + sotChangeCount.Count) > 0
		needSync := true

		return serviceList, needSync, nil

	default:
		return nil, false, nil
	}
}

func collectUniqueGroupIDs(changeDataList map[string]contract.ServiceChangeData) []string {
	groupIDSet := make(map[string]struct{})

	for serviceID := range changeDataList {
		groupIDs := changeDataList[serviceID].Service.GroupIDs
		for _, groupID := range groupIDs {
			groupIDSet[groupID] = struct{}{}

		}
	}

	groupIDs := make([]string, 0, len(groupIDSet))
	for groupID := range groupIDSet {
		groupIDs = append(groupIDs, groupID)
	}

	return groupIDs
}

func (s *Service) getReplicaServiceChanges(
	lastChangeID string,
) (*contract.PendingServiceChange, error) {
	replicaChangeMetadata, err := s.serviceService.Replica.GetChangeCount(
		s.context.SelectedSot.ID,
		lastChangeID,
	)
	if err != nil {
		return nil, err
	}

	if replicaChangeMetadata.Count == 0 {
		return nil, nil
	}

	return s.serviceService.Replica.GetChangesAfter(
		s.context.SelectedSot.ID,
		replicaChangeMetadata,
	)
}

func (s *Service) getSotServiceChanges(
	lastChangeID string,
) (*contract.PendingServiceChange, *tacenvacontract.ChangeMetadata, error) {
	// changeMetadata, err := s.appDeps.Client.GetServiceChangesCount(
	// 	s.context.SelectedSot.Address,
	// 	lastChangeID,
	// )
	// if err != nil {
	// 	return nil, nil, err
	// }

	// if changeMetadata.Count == 0 {
	// 	return nil, changeMetadata, nil
	// }

	// pendingChanges, err := s.appDeps.Client.GetServiceChanges(
	// 	s.context.SelectedSot.Address,
	// 	changeMetadata,
	// )
	// if err != nil {
	// 	return nil, nil, err
	// }

	// return pendingChanges, changeMetadata, nil
	return nil, nil, nil
}

func (s *Service) ForceResync() error {
	if s.context == nil {
		return errors.New("context is nil")
	}

	if !s.context.IsRemote {
		return errors.New("force resync is only available for remote nodes")
	}

	if s.context.SelectedSot == nil {
		return errors.New("selected source of truth is nil")
	}

	if !s.appDeps.Client.IsReachable(
		s.context.SelectedSot.Address,
	) {
		return errors.New("source of truth is unreachable")
	}

	serviceDir := s.appDeps.Config.Path(
		config.NodeDirName,
		s.context.SelectedSot.ID,
		"service",
	)

	entries, err := os.ReadDir(serviceDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to read replica service directory: %w", err)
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

	if err := s.serviceService.ResetSync(
		s.context.SelectedSot.ID,
	); err != nil {
		return err
	}

	return s.SyncService()
}

func (s *Service) SyncService() error {
	if !s.context.IsRemote {
		return nil
	}

	lastChangeID, err := s.serviceService.GetSyncLatestChangeID(s.context.SelectedSot.ID)
	if err != nil {
		return err
	}

	replicaChanges, err := s.getReplicaServiceChanges(lastChangeID)
	if err != nil {
		return err
	}

	sotChanges, _, err := s.getSotServiceChanges(lastChangeID)
	if err != nil {
		return err
	}

	// sotChanges, sotChangeMetadata, err := s.getSotServiceChanges(lastChangeID)
	// if err != nil {
	// 	return err
	// }

	var appliedOnSot *contract.PendingServiceChange
	if replicaChanges != nil {
		groupIDs := collectUniqueGroupIDs(replicaChanges.ServiceChangeDataList)
		publicKeyOfGroups, err := s.appDeps.Client.PublicKeyOfGroups(
			s.context.SelectedSot.Address,
			groupIDs,
		)
		if err != nil {
			return err
		}
		writerGroupKeyPair := s.context.SelectedSot.Auth.KeyPairOfAccessUnit
		for serviceID := range replicaChanges.ServiceChangeDataList {
			serviceChangeData := replicaChanges.ServiceChangeDataList[serviceID]
			serviceData := serviceChangeData.Service
			if len(serviceData.GroupIDs) == 0 {
				continue
			}

			unwrappedServiceKey, err := writerGroupKeyPair.Open(serviceData.WrappedKey)
			if err != nil {
				return err
			}

			for _, groupID := range serviceData.GroupIDs {
				publicKey := publicKeyOfGroups[groupID]
				keyPairOfAccessGroup := keyring.FromPublicKey(publicKey)

				wrappedServiceKey, err := keyPairOfAccessGroup.Seal(unwrappedServiceKey)
				if err != nil {
					return err
				}
				access := tacvarsentity.ServiceAccess{
					ServiceID:         serviceID,
					AccessGroupID:     groupID,
					WrappedServiceKey: wrappedServiceKey,
				}
				serviceChangeData.ServiceAccessList = append(serviceChangeData.ServiceAccessList, access)
			}

			serviceChangeData.Service.WrappedKey = ""
			replicaChanges.ServiceChangeDataList[serviceID] = serviceChangeData
		}

		// appliedOnSot, err = s.appDeps.Client.SyncService(
		// 	s.context.SelectedSot.Address,
		// 	sotChangeMetadata,
		// 	// &tacenvacontract.ChangeMetadata{
		// 	// 	Count:    sotChangeMetadata.Count,
		// 	// 	ChangeID: lastChangeID,
		// 	// },
		// 	replicaChanges,
		// )
		// if err != nil {
		// 	return err
		// }

		// debug.LogJSON("applied on sot", appliedOnSot)

		for _, change := range appliedOnSot.SyncChanges {
			if change.Operation != tacenvaentity.OperationCreate {
				continue
			}

			serviceID := change.EntityID
			recordBlob, err := s.serviceService.Replica.GetRecordBlob(serviceID)
			if err != nil {
				return err
			}

			if err := s.appDeps.Client.StoreRecordBlob(
				s.context.SelectedSot.Address,
				serviceID,
				recordBlob,
			); err != nil {
				return err
			}
		}
	}

	if err := s.serviceService.Replica.Sync(
		s.context.SelectedSot.ID,
		s.context.SelectedSot.AccessGroup.ID,
		replicaChanges,
		sotChanges,
	); err != nil {
		return err
	}

	return s.serviceService.SetSyncStateToBeLatest(s.context.SelectedSot.ID)
}

func (s *Service) CreateService(
	serviceName string,
	groupIDs []string,
) (string, error) {
	if err := genericerror.ValidateRequired(map[string]any{
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return "", err
	}

	var (
		syncChangeID string
		service      = &tacvarsentity.Service{
			Name:     serviceName,
			GroupIDs: groupIDs,
		}
	)

	if !s.context.IsRemote {
		if err := s.serviceService.Sot.Create(
			s.context.AuthorizedUser,
			service,
			&syncChangeID,
		); err != nil {
			return "", err
		}

		return service.ID, nil
	}

	if err := s.serviceService.Replica.Create(
		service,
		s.context.SelectedSot.ID,
		&syncChangeID,
		&s.context.SelectedSot.Auth.KeyPairOfAccessUnit,
	); err != nil {
		return "", err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		if err := s.SyncService(); err != nil {
			return service.ID, err
		}
	}

	return service.ID, nil
}

func (s *Service) UpdateService(
	serviceData *tacvarsentity.Service,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"service":                  serviceData,
		"service id":               serviceData.ID,
		"service name":             serviceData.Name,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	var (
		syncChangeID string
	)

	if !s.context.IsRemote {
		wrappedServiceKey, err := s.GetWrappedServiceKey(serviceData.ID)
		if err != nil {
			return err
		}

		unwrappedServiceKey, err := s.context.SelectedSot.AccessGroup.KeyPair.Open(wrappedServiceKey)

		err = s.serviceService.Sot.Update(
			s.context.AuthorizedUser,
			serviceData,
			unwrappedServiceKey,
			&syncChangeID,
		)

		return err
	}

	err := s.serviceService.Replica.Update(
		serviceData,
		s.context.SelectedSot.ID,
		&syncChangeID,
	)
	if err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		if err = s.SyncService(); err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) DeleteService(
	serviceData *tacvarsentity.Service,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"service":                  serviceData,
		"service id":               serviceData.ID,
		"service name":             serviceData.Name,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	var (
		syncChangeID string
	)

	if !s.context.IsRemote {
		err := s.serviceService.Sot.Delete(
			s.context.AuthorizedUser,
			serviceData.ID,
			s.context.SelectedSot.ID,
			&syncChangeID,
		)

		return err
	}

	err := s.serviceService.Replica.Delete(
		serviceData.ID,
		s.context.SelectedSot.ID,
		&syncChangeID,
	)
	if err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		err = s.SyncService()
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) GetWrappedServiceKey(
	serviceID string,
) (string, error) {
	if !s.context.IsRemote {
		return s.serviceService.Sot.GetWrappedKey(
			s.context.AuthorizedUser,
			serviceID,
		)
	}

	return s.serviceService.Replica.GetWrappedKey(serviceID)
}

func (s *Service) AllAccessGroup(refresh bool) ([]tacenvaentity.AccessGroup, error) {
	currentGroup, err := s.serviceService.AllAccessGroup(
		s.context.SelectedSot.ID,
	)
	if err != nil {
		return nil, err
	}

	if refresh && s.context.IsRemote {
		groups, err := s.appDeps.Client.GetAllAccessGroup(
			s.context.SelectedSot.Address,
		)
		if err != nil {
			return currentGroup, err
		}

		// debug.LogJSON("updated group", groups)

		err = s.serviceService.SyncGroups(
			s.context.SelectedSot.ID,
			groups,
			nil,
		)
		if err != nil {
			return currentGroup, err
		}

		currentGroup = groups
	}

	return currentGroup, nil
}
