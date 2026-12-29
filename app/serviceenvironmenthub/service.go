package serviceenvironmenthub

import (
	"fmt"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	"github.com/tacenva/tacenva-core/genericerror"
	"github.com/tacenva/tacenva-core/util/keyring"
	operationsentity "github.com/tacenva/tacenva-services/entity"
	"github.com/tacenva/tacvars-core/contract"
	tacvarsentity "github.com/tacenva/tacvars-core/entity"
)

func (h *Hub) serviceList(
	isWriter bool,
) ([]tacvarsentity.Service, bool, error) {
	var (
		serviceList []tacvarsentity.Service
		err         error
	)

	if !h.context.IsRemote {
		serviceList, err = h.serviceCore.Sot.List(
			h.context.AuthorizedUser,
		)
		if err != nil {
			return nil, false, err
		}

		return serviceList, false, nil
	}

	serviceList, err = h.serviceCore.Replica.List(
		h.context.SelectedSot.AccessGroup.ID,
	)
	if err != nil {
		return nil, false, err
	}

	if !h.appDeps.Client.IsReachable(
		h.context.SelectedSot.Address,
	) {
		return serviceList, false, nil
	}

	switch h.context.SelectedSot.SyncMode {
	case operationsentity.SyncModeAuto:
		err = h.syncService(isWriter)
		return serviceList, err != nil, err

	case operationsentity.SyncModeManual:
		lastChangeID, err := h.serviceCore.GetSyncLatestChangeID(
			h.context.SelectedSot.ID,
		)
		if err != nil {
			return serviceList, false, err
		}

		replicaChangeMetadata, err := h.serviceCore.Replica.GetChangeCount(
			h.context.SelectedSot.ID,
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

		sotChangeCount, err := h.appDeps.Client.GetServiceChangesCount(
			h.context.SelectedSot.Address,
			lastChangeID,
		)
		if err != nil {
			return serviceList, false, err
		}

		needSync := replicaChangeMetadata.Count+sotChangeCount.Count > 0
		return serviceList, needSync, nil

	default:
		return nil, false, nil
	}
}

func collectUniqueServiceGroupIDs(
	changeDataList map[string]contract.ServiceChangeData,
) []string {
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

func (h *Hub) getReplicaServiceChanges(
	lastChangeID string,
) (*contract.PendingServiceChange, error) {
	replicaChangeMetadata, err := h.serviceCore.Replica.GetChangeCount(
		h.context.SelectedSot.ID,
		lastChangeID,
	)
	if err != nil {
		return nil, err
	}

	if replicaChangeMetadata.Count == 0 {
		return nil, nil
	}

	return h.serviceCore.Replica.GetChangesAfter(
		h.context.SelectedSot.ID,
		replicaChangeMetadata,
	)
}

func (h *Hub) getSotServiceChanges(
	lastChangeID string,
) (*contract.PendingServiceChange, *tacenvacontract.ChangeMetadata, error) {
	changeMetadata, err := h.appDeps.Client.GetServiceChangesCount(
		h.context.SelectedSot.Address,
		lastChangeID,
	)
	if err != nil {
		return nil, nil, err
	}

	if changeMetadata.Count == 0 {
		return nil, changeMetadata, nil
	}

	pendingChanges, err := h.appDeps.Client.GetServiceChanges(
		h.context.SelectedSot.Address,
		changeMetadata,
	)
	if err != nil {
		return nil, nil, err
	}

	return pendingChanges, changeMetadata, nil
}

func (h *Hub) resetServiceSync() error {
	return h.serviceCore.ResetSync(
		h.context.SelectedSot.ID,
	)
}

func (h *Hub) syncService(
	isWriter bool,
) error {
	if !h.context.IsRemote {
		return nil
	}

	lastChangeID, err := h.serviceCore.GetSyncLatestChangeID(
		h.context.SelectedSot.ID,
	)
	if err != nil {
		return err
	}

	replicaChanges, err := h.getReplicaServiceChanges(lastChangeID)
	if err != nil {
		return err
	}

	sotChanges, sotChangeMetadata, err := h.getSotServiceChanges(lastChangeID)
	if err != nil {
		return err
	}

	if replicaChanges != nil {
		groupIDs := collectUniqueServiceGroupIDs(
			replicaChanges.ServiceChangeDataList,
		)

		publicKeyOfGroups, err := h.appDeps.Client.PublicKeyOfGroups(
			h.context.SelectedSot.Address,
			groupIDs,
		)
		if err != nil {
			return err
		}

		writerGroupKeyPair := h.context.SelectedSot.AccessGroup.KeyPair

		for serviceID := range replicaChanges.ServiceChangeDataList {
			serviceChangeData := replicaChanges.ServiceChangeDataList[serviceID]
			serviceData := serviceChangeData.Service

			if len(serviceData.GroupIDs) == 0 {
				continue
			}

			unwrappedServiceKey, err := writerGroupKeyPair.Open(
				serviceData.WrappedKey,
			)
			if err != nil {
				return err
			}

			for _, groupID := range serviceData.GroupIDs {
				publicKey := publicKeyOfGroups[groupID]
				keyPairOfAccessGroup := keyring.FromPublicKey(publicKey)

				wrappedServiceKey, err := keyPairOfAccessGroup.Seal(
					unwrappedServiceKey,
				)
				if err != nil {
					return err
				}

				access := tacvarsentity.ServiceAccess{
					ServiceID:         serviceID,
					AccessGroupID:     groupID,
					WrappedServiceKey: wrappedServiceKey,
				}

				serviceChangeData.ServiceAccessList = append(
					serviceChangeData.ServiceAccessList,
					access,
				)
			}

			serviceChangeData.Service.WrappedKey = ""

			replicaChanges.ServiceChangeDataList[serviceID] = serviceChangeData
		}

		replicaChanges.Metadata = *sotChangeMetadata

		if isWriter {
			appliedOnSot, err := h.appDeps.Client.SyncService(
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

					serviceID := change.EntityID

					recordBlob, err := h.serviceCore.Replica.GetRecordBlob(serviceID)
					if err != nil {
						return err
					}

					if err := h.appDeps.Client.StoreEnvironmentKeyBlob(
						h.context.SelectedSot.Address,
						serviceID,
						recordBlob,
					); err != nil {
						return err
					}
				}
			}
		}

	}

	if err := h.serviceCore.Replica.Sync(
		h.context.SelectedSot.ID,
		h.context.SelectedSot.AccessGroup.ID,
		replicaChanges,
		sotChanges,
	); err != nil {
		return err
	}

	return h.serviceCore.SetSyncStateToBeLatest(
		h.context.SelectedSot.ID,
	)
}

func (h *Hub) CreateService(
	serviceName string,
	groupIDs []string,
) (string, error) {
	if !h.isWriter {
		return "", genericerror.ErrPermissionDenied
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"context":                  h.context,
		"selected source of truth": h.context.SelectedSot,
	}); err != nil {
		return "", err
	}

	var (
		syncChangeID string
		serviceData  = &tacvarsentity.Service{
			Name:     serviceName,
			GroupIDs: groupIDs,
		}
	)

	if !h.context.IsRemote {
		if err := h.serviceCore.Sot.Create(
			h.context.AuthorizedUser,
			serviceData,
			&syncChangeID,
		); err != nil {
			return "", err
		}

		return serviceData.ID, nil
	}

	if err := h.serviceCore.Replica.Create(
		serviceData,
		h.context.SelectedSot.ID,
		&syncChangeID,
		h.context.SelectedSot.AccessGroup.KeyPair,
	); err != nil {
		return "", err
	}

	if h.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		if err := h.syncService(h.isWriter); err != nil {
			return serviceData.ID, err
		}
	}

	return serviceData.ID, nil
}

func (h *Hub) UpdateService(
	serviceData *tacvarsentity.Service,
) error {
	if !h.isWriter {
		return genericerror.ErrPermissionDenied
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"service":                  serviceData,
		"service id":               serviceData.ID,
		"service name":             serviceData.Name,
		"context":                  h.context,
		"selected source of truth": h.context.SelectedSot,
	}); err != nil {
		return err
	}

	var syncChangeID string

	if !h.context.IsRemote {
		wrappedServiceKey, err := h.GetWrappedServiceKey(serviceData.ID)
		if err != nil {
			return err
		}

		unwrappedServiceKey, err := h.context.SelectedSot.AccessGroup.KeyPair.Open(
			wrappedServiceKey,
		)
		if err != nil {
			return err
		}

		return h.serviceCore.Sot.Update(
			h.context.AuthorizedUser,
			serviceData,
			unwrappedServiceKey,
			&syncChangeID,
		)
	}

	if err := h.serviceCore.Replica.Update(
		serviceData,
		h.context.SelectedSot.ID,
		&syncChangeID,
	); err != nil {
		return err
	}

	if h.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return h.syncService(h.isWriter)
	}

	return nil
}

func (h *Hub) DeleteService(
	serviceData *tacvarsentity.Service,
) error {
	if !h.isWriter {
		return genericerror.ErrPermissionDenied
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"service":                  serviceData,
		"service id":               serviceData.ID,
		"service name":             serviceData.Name,
		"context":                  h.context,
		"selected source of truth": h.context.SelectedSot,
	}); err != nil {
		return err
	}

	var syncChangeID string

	if !h.context.IsRemote {
		return h.serviceCore.Sot.Delete(
			h.context.AuthorizedUser,
			serviceData.ID,
			h.context.SelectedSot.ID,
			&syncChangeID,
		)
	}

	if err := h.serviceCore.Replica.Delete(
		serviceData.ID,
		h.context.SelectedSot.ID,
		&syncChangeID,
	); err != nil {
		return err
	}

	if h.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return h.syncService(h.isWriter)
	}

	return nil
}

func (h *Hub) GetWrappedServiceKey(
	serviceID string,
) (string, error) {
	if !h.context.IsRemote {
		return h.serviceCore.Sot.GetWrappedKey(
			h.context.AuthorizedUser,
			serviceID,
		)
	}

	return h.serviceCore.Replica.GetWrappedKey(serviceID)
}

func (h *Hub) allAccessGroup(
	refresh bool,
) ([]tacenvaentity.AccessGroup, error) {
	currentGroup, err := h.serviceCore.AllAccessGroup(
		h.context.SelectedSot.ID,
	)
	if err != nil {
		return nil, err
	}

	if refresh && h.context.IsRemote {
		groups, err := h.appDeps.Client.GetServiceAllAccessGroup(
			h.context.SelectedSot.Address,
		)
		if err != nil {
			return currentGroup, err
		}

		if err := h.serviceCore.SyncGroups(
			h.context.SelectedSot.ID,
			groups,
			nil,
		); err != nil {
			return currentGroup, err
		}

		currentGroup = groups
	}

	return currentGroup, nil
}
