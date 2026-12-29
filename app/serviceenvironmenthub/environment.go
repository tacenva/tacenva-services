package serviceenvironmenthub

import (
	"errors"
	"fmt"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	"github.com/tacenva/tacenva-core/genericerror"
	"github.com/tacenva/tacenva-core/util/keyring"
	operationsentity "github.com/tacenva/tacenva-services/entity"
	"github.com/tacenva/tacvars-core/contract"
	tacvarsentity "github.com/tacenva/tacvars-core/entity"
)

func (h *Hub) environmentList(isWriter bool) ([]tacvarsentity.Environment, bool, error) {
	var (
		environmentList []tacvarsentity.Environment
		err             error
	)

	if !h.context.IsRemote {
		environmentList, err = h.environmentCore.Sot.List(
			h.context.AuthorizedUser,
		)
		if err != nil {
			return nil, false, err
		}

		return environmentList, false, nil
	}

	environmentList, err = h.environmentCore.Replica.List(
		h.context.SelectedSot.AccessGroup.ID,
	)
	if err != nil {
		return nil, false, err
	}

	if !h.appDeps.Client.IsReachable(
		h.context.SelectedSot.Address,
	) {
		return environmentList, false, nil
	}

	switch h.context.SelectedSot.SyncMode {
	case operationsentity.SyncModeAuto:
		err = h.syncEnvironment(isWriter)
		return environmentList, err != nil, err

	case operationsentity.SyncModeManual:
		lastChangeID, err := h.environmentCore.GetSyncLatestChangeID(
			h.context.SelectedSot.ID,
		)
		if err != nil {
			return environmentList, false, err
		}

		replicaChangeMetadata, err := h.environmentCore.Replica.GetChangeCount(
			h.context.SelectedSot.ID,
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

		sotChangeCount, err := h.appDeps.Client.GetEnvironmentChangesCount(
			h.context.SelectedSot.Address,
			lastChangeID,
		)
		if err != nil {
			return environmentList, false, err
		}

		needSync := replicaChangeMetadata.Count+sotChangeCount.Count > 0
		return environmentList, needSync, nil

	default:
		return nil, false, nil
	}
}

func collectUniqueEnvironmentGroupIDs(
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

func (h *Hub) getReplicaEnvironmentChanges(
	lastChangeID string,
) (*contract.PendingEnvironmentChange, error) {
	replicaChangeMetadata, err := h.environmentCore.Replica.GetChangeCount(
		h.context.SelectedSot.ID,
		lastChangeID,
	)
	if err != nil {
		return nil, err
	}

	if replicaChangeMetadata.Count == 0 {
		return nil, nil
	}

	return h.environmentCore.Replica.GetChangesAfter(
		h.context.SelectedSot.ID,
		replicaChangeMetadata,
	)
}

func (h *Hub) getSotEnvironmentChanges(
	lastChangeID string,
) (*contract.PendingEnvironmentChange, *tacenvacontract.ChangeMetadata, error) {
	changeMetadata, err := h.appDeps.Client.GetEnvironmentChangesCount(
		h.context.SelectedSot.Address,
		lastChangeID,
	)
	if err != nil {
		return nil, nil, err
	}

	if changeMetadata.Count == 0 {
		return nil, changeMetadata, nil
	}

	pendingChanges, err := h.appDeps.Client.GetEnvironmentChanges(
		h.context.SelectedSot.Address,
		changeMetadata,
	)
	if err != nil {
		return nil, nil, err
	}

	return pendingChanges, changeMetadata, nil
}

func (h *Hub) resetEnvironmentSync() error {
	return h.environmentCore.ResetSync(
		h.context.SelectedSot.ID,
	)
}

func (h *Hub) syncEnvironment(
	isWriter bool,
) error {
	if !h.context.IsRemote {
		return nil
	}

	lastChangeID, err := h.environmentCore.GetSyncLatestChangeID(
		h.context.SelectedSot.ID,
	)
	if err != nil {
		return err
	}

	replicaChanges, err := h.getReplicaEnvironmentChanges(lastChangeID)
	if err != nil {
		return err
	}

	sotChanges, sotChangeMetadata, err := h.getSotEnvironmentChanges(lastChangeID)
	if err != nil {
		return err
	}

	var appliedOnSot *contract.PendingEnvironmentChange

	if replicaChanges != nil {
		groupIDs := collectUniqueEnvironmentGroupIDs(
			replicaChanges.EnvironmentChangeDataList,
		)

		publicKeyOfGroups, err := h.appDeps.Client.PublicKeyOfGroups(
			h.context.SelectedSot.Address,
			groupIDs,
		)
		if err != nil {
			return err
		}

		writerGroupKeyPair := h.context.SelectedSot.AccessGroup.KeyPair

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

		replicaChanges.Metadata = *sotChangeMetadata

		if isWriter {
			appliedOnSot, err = h.appDeps.Client.SyncEnvironment(
				h.context.SelectedSot.Address,
				replicaChanges,
			)
			if err != nil {
				return err
			}

			if appliedOnSot != nil {
				for _, change := range appliedOnSot.SyncChanges {
					if change.Operation != tacenvaentity.OperationCreate {
						continue
					}

					environmentID := change.EntityID

					recordBlob, err := h.environmentCore.Replica.GetRecordBlob(environmentID)
					if err != nil {
						return err
					}

					serviceID := appliedOnSot.EnvironmentChangeDataList[environmentID].Environment.ServiceID

					if err := h.appDeps.Client.StoreEnvironmentValueBlob(
						h.context.SelectedSot.Address,
						serviceID,
						environmentID,
						recordBlob,
					); err != nil {
						return err
					}
				}
			}
		}
	}

	if err := h.environmentCore.Replica.Sync(
		h.context.SelectedSot.ID,
		h.context.SelectedSot.AccessGroup.ID,
		replicaChanges,
		sotChanges,
	); err != nil {
		return err
	}

	return h.environmentCore.SetSyncStateToBeLatest(
		h.context.SelectedSot.ID,
	)
}

func (h *Hub) CreateEnvironment(
	serviceID string,
	environmentName string,
	groupIDs []string,
	isLocalEnvironment bool,
) error {
	if !h.isWriter {
		return genericerror.ErrPermissionDenied
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"selected source of truth": h.context.SelectedSot,
		"context":                  h.context,
	}); err != nil {
		return err
	}

	if !h.context.IsRemote {
		if isLocalEnvironment {
			serviceDir := h.appDeps.Config.ServiceDir(
				&h.context.SelectedSot.ID,
			)

			return h.environmentCore.Sot.Local.Create(
				serviceDir,
				serviceID,
				*h.masterKey,
			)
		}

		var syncChangeID string

		return h.environmentCore.Sot.Create(
			h.context.AuthorizedUser,
			&tacvarsentity.Environment{
				ServiceID: serviceID,
				Name:      environmentName,
				GroupIDs:  groupIDs,
			},
			&syncChangeID,
		)
	}

	if isLocalEnvironment {
		serviceDir := h.appDeps.Config.ServiceDir(
			&h.context.SelectedSot.ID,
		)

		return h.environmentCore.Replica.Local.Create(
			serviceDir,
			serviceID,
			*h.masterKey,
		)
	}

	var syncChangeID string

	if err := h.environmentCore.Replica.Create(
		&tacvarsentity.Environment{
			Name:     environmentName,
			GroupIDs: groupIDs,
		},
		h.context.SelectedSot.ID,
		&syncChangeID,
		h.context.SelectedSot.AccessGroup.KeyPair,
	); err != nil {
		return err
	}

	if h.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return h.syncEnvironment(h.isWriter)
	}

	return nil
}

func (h *Hub) UpdateEnvironment(
	environmentData *tacvarsentity.Environment,
	masterKey string,
) error {
	if !h.isWriter {
		return genericerror.ErrPermissionDenied
	}

	if environmentData == nil {
		return errors.New("environment is nil")
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"environment id":           environmentData.ID,
		"environment name":         environmentData.Name,
		"context":                  h.context,
		"selected source of truth": h.context.SelectedSot,
	}); err != nil {
		return err
	}

	var syncChangeID string

	if !h.context.IsRemote {
		wrappedEnvironmentKey, err := h.GetWrappedEnvironmentKey(
			environmentData.ID,
		)
		if err != nil {
			return err
		}

		unwrappedEnvironmentKey, err := h.context.SelectedSot.AccessGroup.KeyPair.Open(
			wrappedEnvironmentKey,
		)
		if err != nil {
			return err
		}

		return h.environmentCore.Sot.Update(
			h.context.AuthorizedUser,
			environmentData,
			unwrappedEnvironmentKey,
			&syncChangeID,
		)
	}

	if err := h.environmentCore.Replica.Update(
		environmentData,
		h.context.SelectedSot.ID,
		&syncChangeID,
	); err != nil {
		return err
	}

	if h.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return h.syncEnvironment(h.isWriter)
	}

	return nil
}

func (h *Hub) DeleteEnvironment(
	serviceID string,
	environmentData *tacvarsentity.Environment,
	isLocalEnvironment bool,
	masterKey string,
) error {
	if !h.isWriter {
		return genericerror.ErrPermissionDenied
	}

	if !isLocalEnvironment && environmentData == nil {
		return errors.New("environment is nil")
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"context":                  h.context,
		"selected source of truth": h.context.SelectedSot,
		"service id":               serviceID,
	}); err != nil {
		return err
	}

	if !isLocalEnvironment {
		if err := genericerror.ValidateRequired(map[string]any{
			"environment id":   environmentData.ID,
			"environment name": environmentData.Name,
		}); err != nil {
			return err
		}
	}

	serviceDir := h.appDeps.Config.ServiceDir(
		&h.context.SelectedSot.ID,
	)

	if !h.context.IsRemote {
		if isLocalEnvironment {
			return h.environmentCore.Sot.Local.Delete(
				serviceDir,
				serviceID,
			)
		}

		var syncChangeID string

		return h.environmentCore.Sot.Delete(
			h.context.AuthorizedUser,
			environmentData,
			h.context.SelectedSot.ID,
			&syncChangeID,
		)
	}

	if isLocalEnvironment {
		return h.environmentCore.Replica.Local.Delete(
			serviceDir,
			serviceID,
		)
	}

	var syncChangeID string

	if err := h.environmentCore.Replica.Delete(
		environmentData,
		h.context.SelectedSot.ID,
		&syncChangeID,
	); err != nil {
		return err
	}

	if h.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return h.syncEnvironment(h.isWriter)
	}

	return nil
}

func (h *Hub) GetWrappedEnvironmentKey(
	environmentID string,
) (string, error) {
	if !h.context.IsRemote {
		return h.environmentCore.Sot.GetWrappedKey(
			h.context.AuthorizedUser,
			environmentID,
		)
	}

	return h.environmentCore.Replica.GetWrappedKey(environmentID)
}
