package environment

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
	environmentcore "github.com/tacenva/tacvars-core/environment"
)

var (
	ErrForbidden = errors.New("Forbidden")
)

type Service struct {
	appDeps *app.Deps
	context *app.Context

	environmentService *environmentcore.Service
}

func NewService(
	appDeps *app.Deps,
	context *app.Context,
	environmentService *environmentcore.Service,
	sotService *sourceoftruth.Service,
) *Service {
	return &Service{
		appDeps:            appDeps,
		context:            context,
		environmentService: environmentService,
	}
}

func (s *Service) List() ([]tacvarsentity.Environment, bool, error) {
	var (
		environmentList []tacvarsentity.Environment
		err             error
	)

	if !s.context.IsRemote {
		environmentList, err = s.environmentService.Sot.List(
			s.context.AuthorizedUser,
		)
		if err != nil {
			return nil, false, err
		}

		return environmentList, false, nil
	}

	environmentList, err = s.environmentService.Replica.List(
		s.context.SelectedSot.AccessGroup.ID,
	)
	if err != nil {
		return nil, false, err
	}

	if !s.appDeps.Client.IsReachable(
		s.context.SelectedSot.Address,
	) {
		return environmentList, false, nil
	}

	switch s.context.SelectedSot.SyncMode {
	case operationsentity.SyncModeAuto:
		err = s.SyncEnvironment()

		return environmentList, err != nil, err

	case operationsentity.SyncModeManual:
		lastChangeID, err := s.environmentService.GetSyncLatestChangeID(
			s.context.SelectedSot.ID,
		)
		if err != nil {
			return environmentList, false, err
		}

		replicaChangeMetadata, err := s.environmentService.Replica.GetChangeCount(
			s.context.SelectedSot.ID,
			lastChangeID,
		)
		if err != nil {
			return environmentList, false, err
		}

		if replicaChangeMetadata == nil {
			return environmentList, false, fmt.Errorf(
				"replica change count is nil",
			)
		}

		// sotChangeCount, err := s.appDeps.Client.GetEnvironmentChangesCount(
		// 	s.context.SelectedSot.Address,
		// 	lastChangeID,
		// )
		// if err != nil {
		// 	return environmentList, false, err
		// }

		// needSync := (replicaChangeMetadata.Count + sotChangeCount.Count) > 0
		needSync := true

		return environmentList, needSync, nil

	default:
		return nil, false, nil
	}
}

func collectUniqueGroupIDs(
	changeDataList map[string]contract.EnvironmentChangeData,
) []string {
	groupIDSet := make(map[string]struct{})

	for environmentID := range changeDataList {
		groupIDs := changeDataList[environmentID].Environment.GroupIDs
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

func (s *Service) getReplicaEnvironmentChanges(
	lastChangeID string,
) (*contract.PendingEnvironmentChange, error) {
	replicaChangeMetadata, err := s.environmentService.Replica.GetChangeCount(
		s.context.SelectedSot.ID,
		lastChangeID,
	)
	if err != nil {
		return nil, err
	}

	if replicaChangeMetadata.Count == 0 {
		return nil, nil
	}

	return s.environmentService.Replica.GetChangesAfter(
		s.context.SelectedSot.ID,
		replicaChangeMetadata,
	)
}

func (s *Service) getSotEnvironmentChanges(
	lastChangeID string,
) (*contract.PendingEnvironmentChange, *tacenvacontract.ChangeMetadata, error) {
	// changeMetadata, err := s.appDeps.Client.GetEnvironmentChangesCount(
	// 	s.context.SelectedSot.Address,
	// 	lastChangeID,
	// )
	// if err != nil {
	// 	return nil, nil, err
	// }

	// if changeMetadata.Count == 0 {
	// 	return nil, changeMetadata, nil
	// }

	// pendingChanges, err := s.appDeps.Client.GetEnvironmentChanges(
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
		return fmt.Errorf("failed to read replica environment directory: %w", err)
	}

	for _, entry := range entries {
		path := filepath.Join(serviceDir, entry.Name())

		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf(
				"failed to remove replica environment data %q: %w",
				entry.Name(),
				err,
			)
		}
	}

	if err := os.MkdirAll(serviceDir, 0700); err != nil {
		return fmt.Errorf("failed to recreate replica environment directory: %w", err)
	}

	if err := s.environmentService.ResetSync(
		s.context.SelectedSot.ID,
	); err != nil {
		return err
	}

	return s.SyncEnvironment()
}

func (s *Service) SyncEnvironment() error {
	if !s.context.IsRemote {
		return nil
	}

	lastChangeID, err := s.environmentService.GetSyncLatestChangeID(
		s.context.SelectedSot.ID,
	)
	if err != nil {
		return err
	}

	replicaChanges, err := s.getReplicaEnvironmentChanges(lastChangeID)
	if err != nil {
		return err
	}

	sotChanges, _, err := s.getSotEnvironmentChanges(lastChangeID)
	if err != nil {
		return err
	}

	// sotChanges, sotChangeMetadata, err := s.getSotEnvironmentChanges(lastChangeID)
	// if err != nil {
	// 	return err
	// }

	var appliedOnSot *contract.PendingEnvironmentChange

	if replicaChanges != nil {
		groupIDs := collectUniqueGroupIDs(
			replicaChanges.EnvironmentChangeDataList,
		)

		publicKeyOfGroups, err := s.appDeps.Client.PublicKeyOfGroups(
			s.context.SelectedSot.Address,
			groupIDs,
		)
		if err != nil {
			return err
		}

		writerGroupKeyPair := s.context.SelectedSot.Auth.KeyPairOfAccessUnit

		for environmentID := range replicaChanges.EnvironmentChangeDataList {
			environmentChangeData := replicaChanges.EnvironmentChangeDataList[environmentID]
			environmentData := environmentChangeData.Environment

			if len(environmentData.GroupIDs) == 0 {
				continue
			}

			unwrappedEnvironmentKey, err := writerGroupKeyPair.Open(
				environmentData.WrappedKey,
			)
			if err != nil {
				return err
			}

			for _, groupID := range environmentData.GroupIDs {
				publicKey := publicKeyOfGroups[groupID]
				keyPairOfAccessGroup := keyring.FromPublicKey(publicKey)

				wrappedEnvironmentKey, err := keyPairOfAccessGroup.Seal(
					unwrappedEnvironmentKey,
				)
				if err != nil {
					return err
				}

				access := tacvarsentity.EnvironmentAccess{
					EnvironmentID:         environmentID,
					AccessGroupID:         groupID,
					WrappedEnvironmentKey: wrappedEnvironmentKey,
				}

				environmentChangeData.EnvironmentAccessList = append(
					environmentChangeData.EnvironmentAccessList,
					access,
				)
			}

			environmentChangeData.Environment.WrappedKey = ""
			replicaChanges.EnvironmentChangeDataList[environmentID] = environmentChangeData
		}

		// appliedOnSot, err = s.appDeps.Client.SyncEnvironment(
		// 	s.context.SelectedSot.Address,
		// 	sotChangeMetadata,
		// 	replicaChanges,
		// )
		// if err != nil {
		// 	return err
		// }

		// debug.LogJSON("applied on sot", appliedOnSot)

		if appliedOnSot != nil {
			for _, change := range appliedOnSot.SyncChanges {
				if change.Operation != tacenvaentity.OperationCreate {
					continue
				}

				environmentID := change.EntityID
				recordBlob, err := s.environmentService.Replica.GetRecordBlob(environmentID)
				if err != nil {
					return err
				}

				if err := s.appDeps.Client.StoreRecordBlob(
					s.context.SelectedSot.Address,
					environmentID,
					recordBlob,
				); err != nil {
					return err
				}
			}
		}
	}

	if err := s.environmentService.Replica.Sync(
		s.context.SelectedSot.ID,
		s.context.SelectedSot.AccessGroup.ID,
		replicaChanges,
		sotChanges,
	); err != nil {
		return err
	}

	return s.environmentService.SetSyncStateToBeLatest(
		s.context.SelectedSot.ID,
	)
}

func (s *Service) setEnvironmentConfig(
	serviceID string,
	masterKey string,
) error {
	environmentDir := s.appDeps.Config.Path(
		config.NodeDirName,
		s.context.SelectedSot.ID,
		"service",
		serviceID,
	)

	if !s.context.IsRemote {
		s.environmentService.Sot.SetConfig(environmentDir)
		return nil
	}

	return s.environmentService.Replica.SetConfig(
		environmentDir,
		masterKey,
	)
}

func (s *Service) CreateEnvironment(
	serviceID string,
	environmentName string,
	groupIDs []string,
	isLocalEnvironment bool,
	masterKey string,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"selected source of truth": s.context.SelectedSot,
		"context":                  s.context,
	}); err != nil {
		return err
	}

	if err := s.setEnvironmentConfig(serviceID, masterKey); err != nil {
		return err
	}

	if !s.context.IsRemote {
		if isLocalEnvironment {
			return s.environmentService.Sot.Local.Create(masterKey)
		}

		var syncChangeID string
		return s.environmentService.Sot.Create(
			s.context.AuthorizedUser,
			&tacvarsentity.Environment{
				ServiceID: serviceID,
				Name:      environmentName,
				GroupIDs:  groupIDs,
			},
			&syncChangeID,
		)
	}

	if isLocalEnvironment {
		return s.environmentService.Replica.Local.Create(masterKey)
	}

	var syncChangeID string

	if err := s.environmentService.Replica.Create(
		&tacvarsentity.Environment{
			Name:     environmentName,
			GroupIDs: groupIDs,
		},
		s.context.SelectedSot.ID,
		&syncChangeID,
		&s.context.SelectedSot.Auth.KeyPairOfAccessUnit,
	); err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return s.SyncEnvironment()
	}

	return nil
}

func (s *Service) UpdateEnvironment(
	environmentData *tacvarsentity.Environment,
	masterKey string,
) error {
	if environmentData == nil {
		return errors.New("environment is nil")
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"environment id":           environmentData.ID,
		"environment name":         environmentData.Name,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	if err := s.setEnvironmentConfig(environmentData.ServiceID, masterKey); err != nil {
		return err
	}

	var syncChangeID string

	if !s.context.IsRemote {
		wrappedEnvironmentKey, err := s.GetWrappedEnvironmentKey(
			environmentData.ID,
		)
		if err != nil {
			return err
		}

		unwrappedEnvironmentKey, err := s.context.SelectedSot.AccessGroup.KeyPair.Open(
			wrappedEnvironmentKey,
		)
		if err != nil {
			return err
		}

		return s.environmentService.Sot.Update(
			s.context.AuthorizedUser,
			environmentData,
			unwrappedEnvironmentKey,
			&syncChangeID,
		)
	}

	if err := s.environmentService.Replica.Update(
		environmentData,
		s.context.SelectedSot.ID,
		&syncChangeID,
	); err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return s.SyncEnvironment()
	}

	return nil
}

func (s *Service) DeleteEnvironment(
	serviceID string,
	environmentData *tacvarsentity.Environment,
	isLocal bool,
	masterKey string,
) error {
	if !isLocal && environmentData == nil {
		return errors.New("environment is nil")
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
		"service id":               serviceID,
	}); err != nil {
		return err
	}

	if !isLocal {
		if err := genericerror.ValidateRequired(map[string]any{
			"environment id":   environmentData.ID,
			"environment name": environmentData.Name,
		}); err != nil {
			return err
		}
	}

	if err := s.setEnvironmentConfig(serviceID, masterKey); err != nil {
		return err
	}

	if !s.context.IsRemote {
		if isLocal {
			return s.environmentService.Sot.Local.Delete()
		}

		var syncChangeID string
		return s.environmentService.Sot.Delete(
			s.context.AuthorizedUser,
			environmentData.ID,
			s.context.SelectedSot.ID,
			&syncChangeID,
		)
	}

	if isLocal {
		return s.environmentService.Replica.Local.Delete()
	}

	var syncChangeID string

	if err := s.environmentService.Replica.Delete(
		environmentData.ID,
		s.context.SelectedSot.ID,
		&syncChangeID,
	); err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return s.SyncEnvironment()
	}

	return nil
}

func (s *Service) GetWrappedEnvironmentKey(
	environmentID string,
) (string, error) {
	if !s.context.IsRemote {
		return s.environmentService.Sot.GetWrappedKey(
			s.context.AuthorizedUser,
			environmentID,
		)
	}

	return s.environmentService.Replica.GetWrappedKey(environmentID)
}

func (s *Service) AllAccessGroup(
	refresh bool,
) ([]tacenvaentity.AccessGroup, error) {
	currentGroup, err := s.environmentService.AllAccessGroup(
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

		err = s.environmentService.SyncGroups(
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
