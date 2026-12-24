package vault

import (
	"errors"
	"time"

	"github.com/tacenva/database"
	"github.com/tacenva/tacenva-core/genericerror"
	"github.com/tacenva/tacpass-core/contract"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	operationentity "github.com/tacenva/tacenva-services/entity"
	tacpassentity "github.com/tacenva/tacpass-core/entity"
)

func (s *Service) AppendRecord(
	vault *tacpassentity.Vault,
	record *tacpassentity.VaultRecord,
) (*tacpassentity.VaultRecord, error) {
	if err := genericerror.ValidateRequired(map[string]any{
		"vault":                    vault,
		"vault id":                 vault.ID,
		"record":                   record,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return nil, err
	}

	if record.RenewalPeriod < 0 {
		return nil, errors.New(
			"vault renewal period cannot be negative",
		)
	} else if record.RenewalPeriod > 0 {
		record.LastRenewedAt = time.Now()
	}

	encrypted, err := s.vaultrecordService.Local.SimulateEncryption(record)
	if err != nil {
		return nil, err
	}

	var (
		syncChangeID string
		recordID     string
	)

	if !s.context.IsRemote {
		err = s.vaultrecordService.Local.CreateOnSot(
			s.context.AuthorizedUser,
			&recordID,
			[]byte(encrypted),
			&syncChangeID,
			s.context.SelectedSot.SotIdentity,
		)
		if err != nil {
			return nil, err
		}
	} else {
		err = s.vaultrecordService.Local.CreateOnReplica(
			&recordID,
			[]byte(encrypted),
			&syncChangeID,
		)
		if err != nil {
			return nil, err
		}
	}

	record.ID = recordID

	if s.context.SelectedSot.SyncMode == operationentity.SyncModeAuto {
		err = s.SyncRecord(vault)
		if err != nil {
			return nil, err
		}
	}
	return record, nil
}

func (s *Service) UpdateRecord(
	vault *tacpassentity.Vault,
	record *tacpassentity.VaultRecord,
) (*tacpassentity.VaultRecord, error) {
	if err := genericerror.ValidateRequired(map[string]any{
		"vault":                    vault,
		"record":                   record,
		"vault id":                 vault.ID,
		"record id":                record.ID,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return nil, err
	}

	if record.RenewalPeriod < 0 {
		return nil, errors.New("vault renewal period cannot be negative")
	}

	existingRecord, err := s.vaultrecordService.Local.Find(record.ID)
	if err != nil {
		return nil, err
	}

	// Preserve the existing renewal timestamp.
	record.LastRenewedAt = existingRecord.LastRenewedAt

	now := time.Now()

	// Reset the renewal timestamp when the renewal period changes.
	if existingRecord.RenewalPeriod != record.RenewalPeriod &&
		record.RenewalPeriod > 0 {
		record.LastRenewedAt = now
	}

	// Reset the renewal timestamp when the password changes.
	if existingRecord.Password != record.Password {
		record.LastRenewedAt = now
	}

	encrypted, err := s.vaultrecordService.Local.SimulateEncryption(record)
	if err != nil {
		return nil, err
	}

	var syncChangeID string

	if !s.context.IsRemote {
		err = s.vaultrecordService.Local.UpdateOnSot(
			s.context.AuthorizedUser,
			record.ID,
			[]byte(encrypted),
			&syncChangeID,
			s.context.SelectedSot.SotIdentity,
		)
		if err != nil {
			return nil, err
		}
	} else {
		err = s.vaultrecordService.Local.UpdateOnReplica(
			record.ID,
			[]byte(encrypted),
			&syncChangeID,
		)
		if err != nil {
			return nil, err
		}
	}

	if s.context.SelectedSot.SyncMode == operationentity.SyncModeAuto {
		err = s.SyncRecord(vault)
		if err != nil {
			return nil, err
		}
	}

	return record, nil
}

func (s *Service) DeleteRecord(
	vault *tacpassentity.Vault,
	record *tacpassentity.VaultRecord,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"vault":                    vault,
		"record":                   record,
		"vault id":                 vault.ID,
		"record id":                record.ID,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	var syncChangeID string
	if !s.context.IsRemote {
		err := s.vaultrecordService.Local.DeleteOnSot(
			s.context.AuthorizedUser,
			record.ID,
			&syncChangeID,
			s.context.SelectedSot.SotIdentity,
		)
		if err != nil {
			return err
		}
	} else {
		err := s.vaultrecordService.Local.DeleteOnReplica(
			record.ID,
			&syncChangeID,
		)
		if err != nil {
			return err
		}
	}

	if s.context.SelectedSot.SyncMode == operationentity.SyncModeAuto {
		err := s.SyncRecord(vault)
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) SyncRecord(
	vault *tacpassentity.Vault,
) error {
	// startedAt := time.Now()
	lastChangeID, err := s.vaultrecordService.Local.GetSyncLatestChangeId()
	if err != nil {
		return err
	}

	localChanges, err := s.getLocalRecordChanges(lastChangeID)
	if err != nil {
		return err
	}

	clientChanges, clientChangeMetadata, err := s.getClientRecordChanges(
		vault.ID,
		lastChangeID,
	)
	if err != nil {
		return err
	}

	remoteCount := int64(0)
	if clientChangeMetadata != nil {
		remoteCount = clientChangeMetadata.Count
	}

	localChanges.Metadata = &tacenvacontract.ChangeMetadata{
		Count:    remoteCount,
		ChangeID: lastChangeID,
	}

	err = s.appDeps.Client.SyncRecords(
		s.context.SelectedSot.Address,
		vault.ID,
		localChanges,
	)
	if err != nil {
		return err
	}

	if err := s.vaultrecordService.Local.SyncOnReplica(
		clientChanges,
		localChanges,
	); err != nil {
		return err
	}

	if err := s.vaultrecordService.Local.SetSyncStateToBeLatest(); err != nil {
		return err
	}

	return nil
}

func (s *Service) getLocalRecordChanges(
	lastChangeID string,
) (*contract.PendingVaultRecordChange, error) {
	changeCount, err := s.vaultrecordService.Local.GetChangeCount(
		lastChangeID,
	)
	if err != nil {
		return nil, err
	}

	changeMetadata := &tacenvacontract.ChangeMetadata{
		Count:    changeCount,
		ChangeID: lastChangeID,
	}

	if changeCount == 0 {
		return &contract.PendingVaultRecordChange{
			Metadata: changeMetadata,
		}, nil
	}

	return s.vaultrecordService.Local.GetChangesAfter(changeMetadata)
}

func (s *Service) getClientRecordChanges(
	vaultID string,
	lastChangeID string,
) (*contract.PendingVaultRecordChange, *tacenvacontract.ChangeMetadata, error) {
	changeMetadata, err := s.appDeps.Client.GetRecordChangesCount(
		s.context.SelectedSot.Address,
		vaultID,
		lastChangeID,
	)
	if err != nil {
		return nil, nil, err
	}

	if changeMetadata.Count == 0 {
		return nil, changeMetadata, nil
	}

	pendingChanges, err := s.appDeps.Client.GetRecordChanges(
		s.context.SelectedSot.Address,
		vaultID,
		changeMetadata,
	)
	if err != nil {
		return nil, nil, err
	}

	return pendingChanges, changeMetadata, nil
}

func (s *Service) SelectVault(
	vault *tacpassentity.Vault,
	wrappedVaultKey string,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"vault":                    vault,
		"vault id":                 vault.ID,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	unwrappedVaultKey, err :=
		s.context.SelectedSot.AccessGroup.KeyPair.Open(wrappedVaultKey)
	if err != nil {
		return err
	}

	vaultDir := s.appDeps.Config.VaultDir(&s.context.SelectedSot.ID)

	err = s.vaultrecordService.Local.SetConfig(
		vaultDir,
		s.context.SelectedSot.ID,
		vault.ID,
		string(unwrappedVaultKey),
	)

	if err == nil {
		return nil
	}

	if !errors.Is(err, database.ErrFileNotFound) {
		return err
	}

	if !s.context.IsRemote {
		return err
	}

	recordsBlob, err := s.appDeps.Client.GetVaultRecordBlob(
		s.context.SelectedSot.Address,
		vault.ID,
	)
	if err != nil {
		return err
	}

	if err := s.vaultrecordService.Local.StoreBlob(recordsBlob); err != nil {
		return err
	}

	if err := s.vaultrecordService.Local.OpenVaultDbFile(); err != nil {
		return err
	}

	if err := s.vaultrecordService.Local.SetConfig(
		vaultDir,
		s.context.SelectedSot.ID,
		vault.ID,
		string(unwrappedVaultKey),
	); err != nil {
		return err
	}

	return nil
}

func (s *Service) ListRecord(
	vault *tacpassentity.Vault,
) ([]tacpassentity.VaultRecord, bool, error) {
	var records []tacpassentity.VaultRecord

	withError := func(err error, hasChanges bool) ([]tacpassentity.VaultRecord, bool, error) {
		return records, hasChanges, err
	}

	if err := genericerror.ValidateRequired(map[string]any{
		"vault":                    vault,
		"vault id":                 vault.ID,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return withError(err, false)
	}

	var err error
	records, err = s.vaultrecordService.Local.List()
	if err != nil {
		return withError(err, false)
	}

	if !s.context.IsRemote {
		return withError(nil, false)
	}

	if !s.appDeps.Client.IsReachable(
		s.context.SelectedSot.Address,
	) {
		return withError(nil, false)
	}

	switch s.context.SelectedSot.SyncMode {
	case operationentity.SyncModeAuto:

		if err := s.SyncRecord(vault); err != nil {
			return withError(err, true)
		}

		records, err = s.vaultrecordService.Local.List()
		if err != nil {
			return withError(err, false)
		}

		return withError(nil, false)

	case operationentity.SyncModeManual:

		lastChangeID, err := s.vaultrecordService.Local.GetSyncLatestChangeId()
		if err != nil {
			return withError(err, true)
		}

		totalChanges, err := s.vaultrecordService.Local.GetChangeCount(lastChangeID)
		if err != nil {
			return withError(err, true)
		}

		changeCount, err := s.appDeps.Client.GetRecordChangesCount(
			s.context.SelectedSot.Address,
			vault.ID,
			lastChangeID,
		)
		if err != nil {
			return withError(err, true)
		}

		totalChanges += changeCount.Count

		return withError(nil, totalChanges > 0)

	default:
	}

	return withError(nil, false)
}
