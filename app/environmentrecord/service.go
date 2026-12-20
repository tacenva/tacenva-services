package environmentrecord

import (
	"errors"

	"github.com/tacenva/tacenva-core/config"
	"github.com/tacenva/tacvars-core/entity"
	"github.com/tacenva/tacvars-core/environmentkey"
	"github.com/tacenva/tacvars-core/environmentvalue"

	"github.com/tacenva/tacenva-services/app"
)

var (
	ErrForbidden = errors.New("Forbidden")
)

type EnvironmentAccessKeys = map[EnvironmentID][]byte

type Service struct {
	appDeps *app.Deps
	context *app.Context

	environmentkeyService   *environmentkey.LocalService
	environmentvalueService *environmentvalue.LocalService

	serviceID             string
	environmentAccessKeys EnvironmentAccessKeys
}

func NewService(
	appDeps *app.Deps,
	context *app.Context,

	environmentkeyService *environmentkey.LocalService,
	environmentvalueService *environmentvalue.LocalService,
) *Service {
	return &Service{
		appDeps: appDeps,
		context: context,

		environmentkeyService:   environmentkeyService,
		environmentvalueService: environmentvalueService,
	}
}

func (s *Service) SetConfig(
	serviceID string,
	unwrappedServiceKey string,
	environmentAccessKeys EnvironmentAccessKeys,
) error {
	environmentDir := s.appDeps.Config.Path(
		config.NodeDirName,
		s.context.SelectedSot.ID,
		"service",
		serviceID,
	)

	if err := s.environmentkeyService.Local.SetConfig(
		environmentDir,
		s.context.SelectedSot.ID,
		serviceID,
		"environment_key",
		unwrappedServiceKey,
	); err != nil {
		return err
	}

	s.environmentAccessKeys = environmentAccessKeys
	s.serviceID = serviceID
	return nil
}

func (s *Service) setEnvValueServiceConfig(
	environmentID EnvironmentID,
) error {
	environmentDir := s.appDeps.Config.Path(
		config.NodeDirName,
		s.context.SelectedSot.ID,
		"service",
		s.serviceID,
	)
	return s.environmentvalueService.Local.SetConfig(
		environmentDir,
		s.context.SelectedSot.ID,
		s.serviceID,
		environmentID,
		string(s.environmentAccessKeys[environmentID]),
	)
}

func (s *Service) saveKeyRecords(
	keyRecords *environmentkey.KeyItems,
) error {
	return s.environmentkeyService.Local.Save(
		keyRecords,
		nil,
		"local",
	)
}

func (s *Service) saveValueRecords(
	valueRecords *environmentvalue.ValueItems,
) error {
	return s.environmentvalueService.Local.Save(
		valueRecords,
		nil,
		"local",
	)
}

func (s *Service) Save(
	records *[]EnvironmentRecord,
) error {
	environmentkeyRecords := make(environmentkey.KeyItems, 0)
	for _, record := range *records {
		environmentkeyRecords = append(
			environmentkeyRecords,
			record.KeyItem,
		)
	}

	err := s.saveKeyRecords(
		&environmentkeyRecords,
	)
	if err != nil {
		return err
	}

	environmentvalueRecords := make(
		map[EnvironmentID]environmentvalue.ValueItems,
	)

	for _, keyRecord := range *records {
		if keyRecord.ValueItems == nil {
			continue
		}

		for environmentID, valueRecord := range *keyRecord.ValueItems {
			valueRecord.Object.ID = keyRecord.Object.ID

			environmentvalueRecords[environmentID] = append(
				environmentvalueRecords[environmentID],
				&valueRecord,
			)
		}
	}

	for environmentID, record := range environmentvalueRecords {
		if err := s.setEnvValueServiceConfig(
			environmentID,
		); err != nil {
			return err
		}
		if err := s.saveValueRecords(
			&record,
		); err != nil {
			return err
		}
	}

	// if s.context.SelectedSot.SyncMode == operationentity.SyncModeAuto {
	// 	err = s.SyncRecord(vault)
	// 	if err != nil {
	// 		return err
	// 	}
	// }
	return nil
}

// func (s *Service) SyncRecord(
// 	vault *tacpassentity.Vault,
// ) error {
// 	// startedAt := time.Now()

// 	// log.Printf(
// 	// 	"[SyncRecord] started: vault_id=%s",
// 	// 	vault.ID,
// 	// )

// 	// log.Printf("[SyncRecord] getting local latest change ID")

// 	lastChangeID, err := s.vaultrecordService.Local.GetSyncLatestChangeId()
// 	if err != nil {
// 		// log.Printf("[SyncRecord] failed to get latest change ID: %v", err)
// 		return err
// 	}

// 	// log.Printf(
// 	// 	"[SyncRecord] latest change ID: %s",
// 	// 	lastChangeID,
// 	// )

// 	// log.Printf("[SyncRecord] getting local record changes")

// 	localChanges, err := s.getLocalRecordChanges(lastChangeID)
// 	if err != nil {
// 		// log.Printf("[SyncRecord] failed to get local changes: %v", err)
// 		return err
// 	}

// 	// localCount := 0
// 	// if localChanges != nil {
// 	// 	localCount = len(localChanges.SyncChanges)
// 	// }

// 	// log.Printf(
// 	// 	"[SyncRecord] local changes fetched: count=%d",
// 	// 	localCount,
// 	// )

// 	// log.Printf("[SyncRecord] getting remote record changes")

// 	clientChanges, clientChangeMetadata, err := s.getClientRecordChanges(
// 		vault.ID,
// 		lastChangeID,
// 	)
// 	if err != nil {
// 		// log.Printf("[SyncRecord] failed to get remote changes: %v", err)
// 		return err
// 	}

// 	remoteCount := int64(0)
// 	if clientChangeMetadata != nil {
// 		remoteCount = clientChangeMetadata.Count
// 	}

// 	// log.Printf(
// 	// 	"[SyncRecord] remote changes fetched: count=%d",
// 	// 	remoteCount,
// 	// )

// 	// log.Printf("[SyncRecord] sending changes to server")

// 	err = s.appDeps.Client.SyncRecords(
// 		s.context.SelectedSot.Address,
// 		vault.ID,
// 		&tacenvacontract.ChangeMetadata{
// 			Count:    remoteCount,
// 			ChangeID: lastChangeID,
// 		},
// 		localChanges,
// 	)
// 	if err != nil {
// 		// log.Printf("[SyncRecord] server sync failed: %v", err)
// 		return err
// 	}

// 	// log.Printf("[SyncRecord] server sync completed")

// 	// log.Printf("[SyncRecord] applying changes locally")

// 	if err := s.vaultrecordService.Local.SyncOnReplica(
// 		clientChanges,
// 		localChanges,
// 	); err != nil {
// 		// log.Printf("[SyncRecord] local sync failed: %v", err)
// 		return err
// 	}

// 	// log.Printf("[SyncRecord] local sync completed")

// 	// log.Printf("[SyncRecord] updating sync state")

// 	if err := s.vaultrecordService.Local.SetSyncStateToBeLatest(); err != nil {
// 		// log.Printf("[SyncRecord] failed to update sync state: %v", err)
// 		return err
// 	}

// 	// log.Printf(
// 	// 	"[SyncRecord] completed: vault_id=%s, duration=%s",
// 	// 	vault.ID,
// 	// 	time.Since(startedAt),
// 	// )

// 	return nil
// }

// func (s *Service) getLocalRecordChanges(
// 	lastChangeID string,
// ) (*contract.PendingVaultRecordChange, error) {
// 	changeCount, err := s.vaultrecordService.Local.GetChangeCount(
// 		lastChangeID,
// 	)
// 	if err != nil {
// 		return nil, err
// 	}

// 	if changeCount == 0 {
// 		return nil, nil
// 	}

// 	return s.vaultrecordService.Local.GetChangesAfter(
// 		&tacenvacontract.ChangeMetadata{
// 			Count:    changeCount,
// 			ChangeID: lastChangeID,
// 		},
// 	)
// }

// func (s *Service) getClientRecordChanges(
// 	vaultID string,
// 	lastChangeID string,
// ) (*contract.PendingVaultRecordChange, *tacenvacontract.ChangeMetadata, error) {
// 	changeMetadata, err := s.appDeps.Client.GetRecordChangesCount(
// 		s.context.SelectedSot.Address,
// 		vaultID,
// 		lastChangeID,
// 	)
// 	if err != nil {
// 		return nil, nil, err
// 	}

// 	if changeMetadata.Count == 0 {
// 		return nil, changeMetadata, nil
// 	}

// 	pendingChanges, err := s.appDeps.Client.GetRecordChanges(
// 		s.context.SelectedSot.Address,
// 		vaultID,
// 		changeMetadata,
// 	)
// 	if err != nil {
// 		return nil, nil, err
// 	}

// 	return pendingChanges, changeMetadata, nil
// }

// func (s *Service) SelectVault(
// 	vault *tacpassentity.Vault,
// 	wrappedVaultKey string,
// ) error {
// 	if err := genericerror.ValidateRequired(map[string]any{
// 		"vault":                    vault,
// 		"vault id":                 vault.ID,
// 		"context":                  s.context,
// 		"selected source of truth": s.context.SelectedSot,
// 	}); err != nil {
// 		return err
// 	}

// 	unwrappedVaultKey, err :=
// 		s.context.SelectedSot.AccessGroup.KeyPair.Open(wrappedVaultKey)
// 	if err != nil {
// 		// log.Printf("[SelectVault] failed to unwrap vault key: %v", err)
// 		return err
// 	}

// 	vaultDir := s.appDeps.Config.Path(
// 		config.NodeDirName,
// 		s.context.SelectedSot.ID,
// 		"vault",
// 	)

// 	err = s.vaultrecordService.Local.SetConfig(
// 		vaultDir,
// 		s.context.SelectedSot.ID,
// 		vault.ID,
// 		string(unwrappedVaultKey),
// 	)

// 	if err == nil {
// 		return nil
// 	}

// 	if !errors.Is(err, database.ErrFileNotFound) {
// 		// log.Printf("[SelectVault] failed to set local vault config: %v", err)
// 		return err
// 	}

// 	if !s.context.IsRemote {
// 		// log.Printf(
// 		// 	"[SelectVault] vault file not found and source is local: vault_id=%s",
// 		// 	vault.ID,
// 		// )
// 		return err
// 	}

// 	recordsBlob, err := s.appDeps.Client.GetRecordBlob(
// 		s.context.SelectedSot.Address,
// 		vault.ID,
// 	)
// 	if err != nil {
// 		// log.Printf("[SelectVault] failed to download record blob: %v", err)
// 		return err
// 	}

// 	if err := s.vaultrecordService.Local.StoreBlob(recordsBlob); err != nil {
// 		// log.Printf("[SelectVault] failed to store record blob: %v", err)
// 		return err
// 	}

// 	if err := s.vaultrecordService.Local.OpenVaultDbFile(); err != nil {
// 		// log.Printf("[SelectVault] failed to open vault database file: %v", err)
// 		return err
// 	}

// 	if err := s.vaultrecordService.Local.SetConfig(
// 		vaultDir,
// 		s.context.SelectedSot.ID,
// 		vault.ID,
// 		string(unwrappedVaultKey),
// 	); err != nil {
// 		// log.Printf("[SelectVault] failed to set vault config after download: %v", err)
// 		return err
// 	}

// 	return nil
// }

func (s *Service) GetEnvironmentRecords(
	environmentIDs []EnvironmentID,
) ([]EnvironmentRecord, bool, error) {
	environmentKeyList, err := s.environmentkeyService.Local.List()
	if err != nil {
		return nil, false, err
	}

	type EnvKeyID = string

	environmentvalueList := make(
		map[EnvironmentID]map[EnvKeyID]*entity.EnvironmentValue,
		len(environmentIDs),
	)

	for _, environmentID := range environmentIDs {
		if err := s.setEnvValueServiceConfig(
			environmentID,
		); err != nil {
			return nil, false, err
		}

		environmentvalueList[environmentID], err =
			s.environmentvalueService.Local.List()
		if err != nil {
			return nil, false, err
		}
	}

	environmentRecords := make(
		[]EnvironmentRecord,
		0,
		len(environmentKeyList),
	)

	for envKeyID, keyRecord := range environmentKeyList {
		valueItems := make(
			map[EnvironmentID]environmentvalue.ValueItem,
			len(environmentIDs),
		)

		for _, environmentID := range environmentIDs {
			valueRecord := environmentvalueList[environmentID][envKeyID]
			if valueRecord != nil {
				valueItems[environmentID] = environmentvalue.ValueItem{
					Object: valueRecord,
				}
			}
		}

		environmentRecords = append(
			environmentRecords,
			EnvironmentRecord{
				KeyItem: &environmentkey.KeyItem{
					Object: keyRecord,
				},
				ValueItems: &valueItems,
			},
		)
	}

	return environmentRecords, false, nil

	// var records []tacpassentity.VaultRecord

	// withError := func(err error, hasChanges bool) ([]tacpassentity.VaultRecord, bool, error) {
	// 	return records, hasChanges, err
	// }

	// if err := genericerror.ValidateRequired(map[string]any{
	// 	"vault":                    vault,
	// 	"vault id":                 vault.ID,
	// 	"context":                  s.context,
	// 	"selected source of truth": s.context.SelectedSot,
	// }); err != nil {
	// 	return withError(err, false)
	// }

	// // log.Printf("[ListRecord] loading local records: vault_id=%s", vault.ID)

	// var err error
	// records, err = s.vaultrecordService.Local.List()
	// if err != nil {
	// 	// log.Printf("[ListRecord] failed to list local records: vault_id=%s, error=%v", vault.ID, err)
	// 	return withError(err, false)
	// }

	// if !s.context.IsRemote {
	// 	// log.Printf("[ListRecord] skipping sync: source is local, vault_id=%s", vault.ID)
	// 	return withError(nil, false)
	// }

	// if !s.appDeps.Client.IsReachable(
	// 	s.context.SelectedSot.Address,
	// ) {
	// 	// log.Printf("[ListRecord] skipping sync: client is unreachable, vault_id=%s", vault.ID)
	// 	return withError(nil, false)
	// }

	// switch s.context.SelectedSot.SyncMode {
	// case operationentity.SyncModeAuto:
	// 	// log.Printf("[ListRecord] starting automatic sync: vault_id=%s", vault.ID)

	// 	if err := s.SyncRecord(vault); err != nil {
	// 		// log.Printf("[ListRecord] automatic sync failed: vault_id=%s, error=%v", vault.ID, err)
	// 		return withError(err, true)
	// 	}

	// 	records, err = s.vaultrecordService.Local.List()
	// 	if err != nil {
	// 		// log.Printf("[ListRecord] failed to reload records after sync: vault_id=%s, error=%v", vault.ID, err)
	// 		return withError(err, false)
	// 	}

	// 	// log.Printf("[ListRecord] automatic sync completed: vault_id=%s, records=%d", vault.ID, len(records))
	// 	return withError(nil, false)

	// case operationentity.SyncModeManual:
	// 	// log.Printf("[ListRecord] checking manual sync changes: vault_id=%s", vault.ID)

	// 	lastChangeID, err := s.vaultrecordService.Local.GetSyncLatestChangeId()
	// 	if err != nil {
	// 		// log.Printf("[ListRecord] failed to get latest sync change ID: vault_id=%s, error=%v", vault.ID, err)
	// 		return withError(err, true)
	// 	}

	// 	totalChanges, err := s.vaultrecordService.Local.GetChangeCount(lastChangeID)
	// 	if err != nil {
	// 		// log.Printf("[ListRecord] failed to get local change count: vault_id=%s, last_change_id=%v, error=%v", vault.ID, lastChangeID, err)
	// 		return withError(err, true)
	// 	}

	// 	changeCount, err := s.appDeps.Client.GetRecordChangesCount(
	// 		s.context.SelectedSot.Address,
	// 		vault.ID,
	// 		lastChangeID,
	// 	)
	// 	if err != nil {
	// 		// log.Printf("[ListRecord] failed to get remote change count: vault_id=%s, last_change_id=%v, error=%v", vault.ID, lastChangeID, err)
	// 		return withError(err, true)
	// 	}

	// 	totalChanges += changeCount.Count

	// 	// log.Printf(
	// 	// 	"[ListRecord] manual sync check completed: vault_id=%s, local_and_remote_changes=%d",
	// 	// 	vault.ID,
	// 	// 	totalChanges,
	// 	// )

	// 	return withError(nil, totalChanges > 0)

	// default:
	// 	// log.Printf(
	// 	// 	"[ListRecord] no sync performed: unsupported sync mode, vault_id=%s, sync_mode=%v",
	// 	// 	vault.ID,
	// 	// 	s.context.SelectedSot.SyncMode,
	// 	// )
	// }

	// return withError(nil, false)
}
