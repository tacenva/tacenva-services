package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tacenva/tacenva-services/app"
	"github.com/tacenva/tacenva-services/app/sourceoftruth"

	"github.com/tacenva/tacenva-core/genericerror"
	"github.com/tacenva/tacenva-core/util/keyring"
	"github.com/tacenva/tacpass-core/contract"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	operationsentity "github.com/tacenva/tacenva-services/entity"
	tacpassentity "github.com/tacenva/tacpass-core/entity"
	vaultCore "github.com/tacenva/tacpass-core/vault"
	vaultrecordCore "github.com/tacenva/tacpass-core/vaultrecord"
)

var (
	ErrForbidden = errors.New("Forbidden")
)

type Service struct {
	appDeps *app.Deps
	context *app.Context

	vaultService       *vaultCore.Service
	vaultrecordService *vaultrecordCore.Service
}

func NewService(
	appDeps *app.Deps,
	context *app.Context,
	vaultService *vaultCore.Service,
	vaultrecordService *vaultrecordCore.Service,
	sotService *sourceoftruth.Service,
) *Service {
	return &Service{
		appDeps:            appDeps,
		context:            context,
		vaultService:       vaultService,
		vaultrecordService: vaultrecordService,
	}
}

func (s *Service) List() ([]tacpassentity.Vault, bool, error) {
	var (
		vaultList []tacpassentity.Vault
		err       error
	)

	if !s.context.IsRemote {
		vaultList, err = s.vaultService.Sot.List(
			s.context.AuthorizedUser,
		)
		if err != nil {
			return nil, false, err
		}

		return vaultList, false, nil
	}

	// debug.LogJSON("selected sot", s.context.SelectedSot)

	vaultList, err = s.vaultService.Replica.List(
		s.context.SelectedSot.AccessGroup.ID,
	)
	if err != nil {
		return nil, false, err
	}

	if !s.appDeps.Client.IsReachable(
		s.context.SelectedSot.Address,
	) {
		return vaultList, false, nil
	}

	switch s.context.SelectedSot.SyncMode {
	case operationsentity.SyncModeAuto:
		err = s.SyncVault()

		return vaultList, err != nil, err

	case operationsentity.SyncModeManual:
		lastChangeID, err := s.vaultService.GetSyncLatestChangeID(
			s.context.SelectedSot.ID,
		)
		if err != nil {
			return vaultList, false, err
		}

		replicaChangeMetadata, err := s.vaultService.Replica.GetChangeCount(
			s.context.SelectedSot.ID,
			lastChangeID,
		)
		if err != nil {
			return vaultList, false, err
		}

		if replicaChangeMetadata == nil {
			return vaultList, false, fmt.Errorf(
				"replica change count is nil",
			)
		}

		sotChangeCount, err := s.appDeps.Client.GetVaultChangesCount(
			s.context.SelectedSot.Address,
			lastChangeID,
		)
		if err != nil {
			return vaultList, false, err
		}

		needSync := (replicaChangeMetadata.Count + sotChangeCount.Count) > 0

		return vaultList, needSync, nil

	default:
		return nil, false, nil
	}
}

func collectUniqueGroupIDs(changeDataList map[string]contract.VaultChangeData) []string {
	groupIDSet := make(map[string]struct{})

	for vaultID := range changeDataList {
		groupIDs := changeDataList[vaultID].Vault.GroupIDs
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

func (s *Service) getReplicaVaultChanges(
	lastChangeID string,
) (*contract.PendingVaultChange, error) {
	replicaChangeMetadata, err := s.vaultService.Replica.GetChangeCount(
		s.context.SelectedSot.ID,
		lastChangeID,
	)
	if err != nil {
		return nil, err
	}

	if replicaChangeMetadata.Count == 0 {
		return nil, nil
	}

	return s.vaultService.Replica.GetChangesAfter(
		s.context.SelectedSot.ID,
		replicaChangeMetadata,
	)
}

func (s *Service) getSotVaultChanges(
	lastChangeID string,
) (*contract.PendingVaultChange, *tacenvacontract.ChangeMetadata, error) {
	changeMetadata, err := s.appDeps.Client.GetVaultChangesCount(
		s.context.SelectedSot.Address,
		lastChangeID,
	)
	if err != nil {
		return nil, nil, err
	}

	if changeMetadata.Count == 0 {
		return nil, changeMetadata, nil
	}

	pendingChanges, err := s.appDeps.Client.GetVaultChanges(
		s.context.SelectedSot.Address,
		changeMetadata,
	)
	if err != nil {
		return nil, nil, err
	}

	return pendingChanges, changeMetadata, nil
}

func (s *Service) ForceResync(masterKey *string) error {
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

	vaultDir := s.appDeps.Config.VaultDir(&s.context.SelectedSot.ID)

	entries, err := os.ReadDir(vaultDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to read replica vault directory: %w", err)
	}

	for _, entry := range entries {
		path := filepath.Join(vaultDir, entry.Name())

		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf(
				"failed to remove replica vault data %q: %w",
				entry.Name(),
				err,
			)
		}
	}

	if err := os.MkdirAll(vaultDir, 0700); err != nil {
		return fmt.Errorf("failed to recreate replica vault directory: %w", err)
	}

	if err := s.vaultService.ResetSync(
		s.context.SelectedSot.ID,
	); err != nil {
		return err
	}

	if err := s.vaultService.Replica.SetConfig(
		vaultDir,
		*masterKey,
	); err != nil {
		return err
	}

	return s.SyncVault()
}

func (s *Service) SyncVault() error {
	if !s.context.IsRemote {
		return nil
	}

	lastChangeID, err := s.vaultService.GetSyncLatestChangeID(s.context.SelectedSot.ID)
	if err != nil {
		return err
	}

	replicaChanges, err := s.getReplicaVaultChanges(lastChangeID)
	if err != nil {
		return err
	}

	sotChanges, sotChangeMetadata, err := s.getSotVaultChanges(lastChangeID)
	if err != nil {
		return err
	}

	var appliedOnSot *contract.PendingVaultChange
	if replicaChanges != nil {
		groupIDs := collectUniqueGroupIDs(replicaChanges.VaultChangeDataList)
		publicKeyOfGroups, err := s.appDeps.Client.PublicKeyOfGroups(
			s.context.SelectedSot.Address,
			groupIDs,
		)
		if err != nil {
			return err
		}
		writerGroupKeyPair := s.context.SelectedSot.AccessGroup.KeyPair
		for vaultID := range replicaChanges.VaultChangeDataList {
			vaultChangeData := replicaChanges.VaultChangeDataList[vaultID]
			vault := vaultChangeData.Vault
			if len(vault.GroupIDs) == 0 {
				continue
			}

			unwrappedVaultKey, err := writerGroupKeyPair.Open(vault.WrappedKey)
			if err != nil {
				// debug.LogJSON("vault key", vault.WrappedKey)
				return err
			}

			for _, groupID := range vault.GroupIDs {
				publicKey := publicKeyOfGroups[groupID]
				keyPairOfAccessGroup := keyring.FromPublicKey(publicKey)

				wrappedVaultKey, err := keyPairOfAccessGroup.Seal(unwrappedVaultKey)
				if err != nil {
					return err
				}
				access := tacpassentity.VaultAccess{
					VaultID:         vaultID,
					AccessGroupID:   groupID,
					WrappedVaultKey: wrappedVaultKey,
				}
				vaultChangeData.VaultAccessList = append(vaultChangeData.VaultAccessList, access)
			}

			vaultChangeData.Vault.WrappedKey = ""
			replicaChanges.VaultChangeDataList[vaultID] = vaultChangeData
		}

		replicaChanges.Metadata = sotChangeMetadata
		appliedOnSot, err = s.appDeps.Client.SyncVault(
			s.context.SelectedSot.Address,
			replicaChanges,
		)
		if err != nil {
			return err
		}

		// debug.LogJSON("applied on sot", appliedOnSot)

		for _, change := range appliedOnSot.SyncChanges {
			if change.Operation != tacenvaentity.OperationCreate {
				continue
			}

			vaultID := change.EntityID
			recordBlob, err := s.vaultService.Replica.GetRecordBlob(vaultID)
			if err != nil {
				return err
			}

			if err := s.appDeps.Client.StoreVaultRecordBlob(
				s.context.SelectedSot.Address,
				vaultID,
				recordBlob,
			); err != nil {
				return err
			}
		}
	}

	if err := s.vaultService.Replica.Sync(
		s.context.SelectedSot.ID,
		s.context.SelectedSot.AccessGroup.ID,
		replicaChanges,
		sotChanges,
	); err != nil {
		return err
	}

	return s.vaultService.SetSyncStateToBeLatest(s.context.SelectedSot.ID)
}

func (s *Service) CreateVault(
	vaultName string,
	groupIDs []string,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	var (
		syncChangeID string
	)

	if !s.context.IsRemote {
		err := s.vaultService.Sot.Create(
			s.context.AuthorizedUser,
			&tacpassentity.Vault{
				Name:     vaultName,
				GroupIDs: groupIDs,
			},
			&syncChangeID,
		)
		if err != nil {
			return err
		}

		return err
	}

	err := s.vaultService.Replica.Create(
		&tacpassentity.Vault{
			Name:     vaultName,
			GroupIDs: groupIDs,
		},
		s.context.SelectedSot.ID,
		&syncChangeID,
		s.context.SelectedSot.AccessGroup.KeyPair,
	)
	if err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		err = s.SyncVault()
	}

	return err
}

func (s *Service) UpdateVault(
	vault *tacpassentity.Vault,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"vault":                    vault,
		"vault id":                 vault.ID,
		"vault name":               vault.Name,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	var (
		syncChangeID string
	)

	if !s.context.IsRemote {
		wrappedVaultKey, err := s.GetWrappedVaultKey(vault.ID)
		if err != nil {
			return err
		}

		unwrappedVaultKey, err := s.context.SelectedSot.AccessGroup.KeyPair.Open(wrappedVaultKey)

		err = s.vaultService.Sot.Update(
			s.context.AuthorizedUser,
			vault,
			unwrappedVaultKey,
			&syncChangeID,
		)

		return err
	}

	err := s.vaultService.Replica.Update(
		vault,
		s.context.SelectedSot.ID,
		&syncChangeID,
	)
	if err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		if err = s.SyncVault(); err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) DeleteVault(
	vault *tacpassentity.Vault,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"vault":                    vault,
		"vault id":                 vault.ID,
		"vault name":               vault.Name,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	var (
		syncChangeID string
	)

	if !s.context.IsRemote {
		err := s.vaultService.Sot.Delete(
			s.context.AuthorizedUser,
			vault.ID,
			s.context.SelectedSot.ID,
			&syncChangeID,
		)

		return err
	}

	err := s.vaultService.Replica.Delete(
		vault.ID,
		s.context.SelectedSot.ID,
		&syncChangeID,
	)
	if err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		err = s.SyncVault()
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) GetWrappedVaultKey(
	vaultID string,
) (string, error) {
	if !s.context.IsRemote {
		return s.vaultService.Sot.GetWrappedKey(
			s.context.AuthorizedUser,
			vaultID,
		)
	}

	return s.vaultService.Replica.GetWrappedKey(vaultID)
}

func (s *Service) AllAccessGroup(refresh bool) ([]tacenvaentity.AccessGroup, error) {
	currentGroup, err := s.vaultService.AllAccessGroup(
		s.context.SelectedSot.ID,
	)
	if err != nil {
		return nil, err
	}

	if refresh && s.context.IsRemote {
		groups, err := s.appDeps.Client.GetVaultAllAccessGroup(
			s.context.SelectedSot.Address,
		)
		if err != nil {
			return currentGroup, err
		}

		// debug.LogJSON("updated group", groups)

		err = s.vaultService.SyncGroups(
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
