package environmentrecord

import (
	"errors"
	"fmt"
	"sort"

	"github.com/tacenva/database"
	"github.com/tacenva/tacvars-core/entity"
	"github.com/tacenva/tacvars-core/environmentkey"
	"github.com/tacenva/tacvars-core/environmentrecord"
	"github.com/tacenva/tacvars-core/environmentvalue"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	"github.com/tacenva/tacenva-services/app"
	operationsentity "github.com/tacenva/tacenva-services/entity"
	tacvarscontract "github.com/tacenva/tacvars-core/contract"
)

var (
	ErrForbidden = errors.New("Forbidden")
)

const LocalEnvironmentID = environmentvalue.LocalEnvironmentValueFilename

type Service struct {
	appDeps *app.Deps
	context *app.Context

	environmentRecordService *environmentrecord.LocalService
	AccessKeys               environmentrecord.EnvironmentAccessKeys
}

func NewService(
	appDeps *app.Deps,
	context *app.Context,
	environmentRecordService *environmentrecord.LocalService,
) *Service {
	return &Service{
		appDeps:                  appDeps,
		context:                  context,
		environmentRecordService: environmentRecordService,
	}
}

func (s *Service) SetConfig(
	wrappedServiceAccessKey string,
	environments []entity.Environment,
	masterKey string,
) error {
	unwrappedServiceKey, err := s.context.SelectedSot.AccessGroup.KeyPair.Open(
		wrappedServiceAccessKey,
	)
	if err != nil {
		return fmt.Errorf(
			"open service key: %w",
			err,
		)
	}

	environmentAccessKeys := make(
		map[environmentrecord.EnvironmentID]string,
		len(environments),
	)

	for _, env := range environments {
		unwrappedKey, err := s.context.SelectedSot.AccessGroup.KeyPair.Open(
			env.WrappedKey,
		)
		if err != nil {
			return fmt.Errorf(
				"open environment key %s: %w",
				env.ID,
				err,
			)
		}

		environmentAccessKeys[env.ID] = string(unwrappedKey)
	}

	environmentAccessKeys[LocalEnvironmentID] = masterKey

	s.AccessKeys = environmentrecord.EnvironmentAccessKeys{
		Service:      string(unwrappedServiceKey),
		Environments: environmentAccessKeys,
	}

	return nil
}

func (s *Service) Save(
	serviceID string,
	environmentIDs []string,
	records *[]environmentrecord.EnvironmentRecord,
) error {
	if records == nil {
		return nil
	}

	// debug.LogJSON("environment ids", environmentIDs)
	// debug.LogJSON("records list", records)

	sotID := s.context.SelectedSot.ID
	serviceDir := s.appDeps.Config.ServiceDir(&sotID)

	lastKeyChangeID, lastValueChangeIDs, err := s.environmentRecordService.GetSyncLatestChangeId(
		sotID,
		serviceID,
		environmentIDs,
	)
	if err != nil {
		return err
	}

	formattedLastValueChangeIDs := make(
		map[environmentrecord.EnvironmentID]*string,
		len(lastValueChangeIDs),
	)

	for environmentID, valueChangeID := range lastValueChangeIDs {
		changeID := valueChangeID
		formattedLastValueChangeIDs[environmentID] = &changeID
	}

	environmentAccess := environmentrecord.EnvironmentAccess{
		AccessKey:         s.AccessKeys,
		LastKeyChangeID:   &lastKeyChangeID,
		LastValueChangeID: formattedLastValueChangeIDs,
	}

	if s.context.IsRemote {
		err = s.environmentRecordService.SaveOnReplica(
			sotID,
			serviceDir,
			serviceID,
			records,
			environmentAccess,
		)
	} else {
		err = s.environmentRecordService.SaveOnSot(
			s.context.AuthorizedUser,
			sotID,
			serviceDir,
			serviceID,
			records,
			environmentAccess,
			s.context.AuthorizedUser.SotIdentity,
		)
	}

	if err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		return s.SyncRecord(serviceID, environmentIDs)
	}

	return nil
}

func (s *Service) getEnvironmentRecords(
	serviceDir,
	serviceID string,
	environmentIDs []environmentrecord.EnvironmentID,
) ([]environmentrecord.EnvironmentRecord, error) {
	environmentKeyList, err := s.environmentRecordService.KeyList(
		serviceDir,
		serviceID,
		s.AccessKeys.Service,
	)
	if err != nil {
		if !errors.Is(err, database.ErrFileNotFound) || !s.context.IsRemote {
			return nil, err
		}

		recordBlob, err := s.appDeps.Client.GetEnvironmentKeyBlob(
			s.context.SelectedSot.Address,
			serviceID,
		)
		if err != nil {
			return nil, err
		}

		if err := s.environmentRecordService.StoreKeyBlob(
			serviceDir,
			serviceID,
			recordBlob,
		); err != nil {
			return nil, err
		}

		environmentKeyList, err = s.environmentRecordService.KeyList(
			serviceDir,
			serviceID,
			s.AccessKeys.Service,
		)
		if err != nil {
			return nil, err
		}
	}

	environmentValueList := make(
		map[environmentrecord.EnvironmentID]map[string]*entity.EnvironmentValue,
		len(environmentIDs),
	)

	for _, environmentID := range environmentIDs {
		accessKey := s.AccessKeys.Environments[environmentID]

		valueRecords, err := s.environmentRecordService.ValueList(
			serviceDir,
			serviceID,
			environmentID,
			accessKey,
		)
		if err != nil {
			if !errors.Is(err, database.ErrFileNotFound) || !s.context.IsRemote {
				return nil, err
			}

			if environmentID == LocalEnvironmentID {
				if err := s.environmentRecordService.InitLocalEnvironment(
					serviceDir,
					serviceID,
					accessKey,
				); err != nil {
					return nil, err
				}
			} else {
				recordBlob, err := s.appDeps.Client.GetEnvironmentValueBlob(
					s.context.SelectedSot.Address,
					serviceID,
					environmentID,
				)
				if err != nil {
					return nil, err
				}

				if err := s.environmentRecordService.StoreValueBlob(
					serviceDir,
					serviceID,
					environmentID,
					recordBlob,
				); err != nil {
					return nil, err
				}
			}

			valueRecords, err = s.environmentRecordService.ValueList(
				serviceDir,
				serviceID,
				environmentID,
				accessKey,
			)
			if err != nil {
				return nil, err
			}
		}

		valueRecordMap := make(
			map[string]*entity.EnvironmentValue,
			len(valueRecords),
		)

		for _, valueRecord := range valueRecords {
			valueRecordMap[valueRecord.ID] = valueRecord
		}

		environmentValueList[environmentID] = valueRecordMap
	}

	environmentKeyIDs := make([]string, 0, len(environmentKeyList))

	for envKeyID := range environmentKeyList {
		environmentKeyIDs = append(environmentKeyIDs, envKeyID)
	}

	sort.Strings(environmentKeyIDs)

	environmentRecords := make(
		[]environmentrecord.EnvironmentRecord,
		0,
		len(environmentKeyIDs),
	)

	for _, envKeyID := range environmentKeyIDs {
		keyRecord := environmentKeyList[envKeyID]

		valueItems := make(
			map[environmentrecord.EnvironmentID]environmentvalue.ValueItem,
			len(environmentIDs),
		)

		for _, environmentID := range environmentIDs {
			valueRecord := environmentValueList[environmentID][envKeyID]
			if valueRecord == nil {
				continue
			}

			valueItems[environmentID] = environmentvalue.ValueItem{
				Object: valueRecord,
			}
		}

		environmentRecords = append(
			environmentRecords,
			environmentrecord.EnvironmentRecord{
				KeyItem: &environmentkey.KeyItem{
					Object: keyRecord,
				},
				ValueItems: &valueItems,
			},
		)
	}

	return environmentRecords, nil
}

func (s *Service) GetEnvironmentRecords(
	serviceID string,
	environmentIDs []environmentrecord.EnvironmentID,
) ([]environmentrecord.EnvironmentRecord, bool, error) {
	sotID := s.context.SelectedSot.ID
	serviceDir := s.appDeps.Config.ServiceDir(&sotID)

	environmentRecords, err := s.getEnvironmentRecords(
		serviceDir,
		serviceID,
		environmentIDs,
	)
	if err != nil {
		return environmentRecords, true, err
	}

	if !s.context.IsRemote {
		return environmentRecords, false, nil
	}

	if !s.appDeps.Client.IsReachable(
		s.context.SelectedSot.Address,
	) {
		return environmentRecords, false, nil
	}

	environmentIDsWithoutLocalID := withoutLocalID(environmentIDs)
	switch s.context.SelectedSot.SyncMode {
	case operationsentity.SyncModeAuto:
		if err := s.SyncRecord(
			serviceID,
			environmentIDsWithoutLocalID,
		); err != nil {
			return environmentRecords, true, err
		}

		environmentRecords, err := s.getEnvironmentRecords(
			serviceDir,
			serviceID,
			environmentIDs,
		)
		if err != nil {
			return environmentRecords, true, err
		}

		return environmentRecords, false, nil

	case operationsentity.SyncModeManual:
		lastKeyChangeID, lastValueChangeIDs, err := s.environmentRecordService.GetSyncLatestChangeId(
			sotID,
			serviceID,
			environmentIDsWithoutLocalID,
		)
		if err != nil {
			return environmentRecords, true, err
		}

		keyTotalChanges, valuesTotalChanges, err := s.environmentRecordService.GetChangeCount(
			sotID,
			serviceID,
			environmentIDsWithoutLocalID,
			lastKeyChangeID,
			lastValueChangeIDs,
		)
		if err != nil {
			return environmentRecords, true, err
		}

		clientChangeMetadata := &tacvarscontract.EnvironmentRecordChangeMetadata{
			Key: tacenvacontract.ChangeMetadata{
				ChangeID: lastKeyChangeID,
			},
			Values: make(
				map[tacvarscontract.EnvironmentID]tacenvacontract.ChangeMetadata,
				len(valuesTotalChanges),
			),
		}

		for environmentID := range valuesTotalChanges {
			clientChangeMetadata.Values[environmentID] = tacenvacontract.ChangeMetadata{
				ChangeID: lastValueChangeIDs[environmentID],
			}
		}

		err = s.appDeps.Client.PopulateEnvironmentRecordChangeCount(
			s.context.SelectedSot.Address,
			serviceID,
			clientChangeMetadata,
		)

		// debug.LogJSON("clientChange Metadata", clientChangeMetadata)
		if err != nil {
			return environmentRecords, true, err
		}

		if clientChangeMetadata.Key.Count+keyTotalChanges > 0 {
			return environmentRecords, true, nil
		}

		for environmentID, changeMetadata := range clientChangeMetadata.Values {
			if changeMetadata.Count+valuesTotalChanges[environmentID] > 0 {
				return environmentRecords, true, nil
			}
		}
	}

	return environmentRecords, false, nil
}

func (s *Service) getLocalRecordChanges(
	sotID,
	serviceDir string,
	serviceID string,
	environmentIDs []environmentrecord.EnvironmentID,
	lastKeyChangeID string,
	lastValueChangeIDs map[environmentrecord.EnvironmentID]string,
) (*tacvarscontract.PendingEnvironmentRecordChange, error) {
	localKeyTotalChanges, localValuesTotalChanges, err := s.environmentRecordService.GetChangeCount(
		sotID,
		serviceID,
		environmentIDs,
		lastKeyChangeID,
		lastValueChangeIDs,
	)
	if err != nil {
		return nil, err
	}

	localChangeMetadata := &tacvarscontract.EnvironmentRecordChangeMetadata{
		Key: tacenvacontract.ChangeMetadata{
			Count: localKeyTotalChanges,
		},
		Values: make(
			map[tacvarscontract.EnvironmentID]tacenvacontract.ChangeMetadata,
			len(localValuesTotalChanges),
		),
	}

	for environmentID, valueTotalChange := range localValuesTotalChanges {
		localChangeMetadata.Values[environmentID] = tacenvacontract.ChangeMetadata{
			Count: valueTotalChange,
		}
	}

	return s.environmentRecordService.GetChangesAfter(
		sotID,
		serviceDir,
		serviceID,
		localChangeMetadata,
	)
}

func (s *Service) getClientRecordChanges(
	serviceID string,
	lastKeyChangeID string,
	lastValueChangeIDs map[environmentrecord.EnvironmentID]string,
) (*tacvarscontract.PendingEnvironmentRecordChange, error) {
	clientChangeMetadata := tacvarscontract.EnvironmentRecordChangeMetadata{
		Key: tacenvacontract.ChangeMetadata{
			ChangeID: lastKeyChangeID,
		},
		Values: make(
			map[tacvarscontract.EnvironmentID]tacenvacontract.ChangeMetadata,
			len(lastValueChangeIDs),
		),
	}

	for environmentID, lastValueChangeID := range lastValueChangeIDs {
		clientChangeMetadata.Values[environmentID] = tacenvacontract.ChangeMetadata{
			ChangeID: lastValueChangeID,
		}
	}

	// debug.LogJSON("clientChangeMetadata before", clientChangeMetadata)
	if err := s.appDeps.Client.PopulateEnvironmentRecordChangeCount(
		s.context.SelectedSot.Address,
		serviceID,
		&clientChangeMetadata,
	); err != nil {
		return nil, err
	}

	// debug.LogJSON("clientChangeMetadata after", clientChangeMetadata)
	return s.appDeps.Client.GetEnvironmentRecordChanges(
		s.context.SelectedSot.Address,
		serviceID,
		&clientChangeMetadata,
	)
}

func withoutLocalID(
	environmentIDs []environmentrecord.EnvironmentID,
) []environmentrecord.EnvironmentID {
	result := make([]environmentrecord.EnvironmentID, 0, len(environmentIDs))

	for _, id := range environmentIDs {
		if id != LocalEnvironmentID {
			result = append(result, id)
		}
	}

	return result
}

func (s *Service) SyncRecord(
	serviceID string,
	environmentIDs []environmentrecord.EnvironmentID,
) error {
	sotID := s.context.SelectedSot.ID
	serviceDir := s.appDeps.Config.ServiceDir(&sotID)

	environmentIDs = withoutLocalID(environmentIDs)

	lastKeyChangeID, lastValueChangeIDs, err := s.environmentRecordService.GetSyncLatestChangeId(
		sotID,
		serviceID,
		environmentIDs,
	)
	if err != nil {
		return err
	}

	localRecordChange, err := s.getLocalRecordChanges(
		sotID,
		serviceDir,
		serviceID,
		environmentIDs,
		lastKeyChangeID,
		lastValueChangeIDs,
	)
	if err != nil {
		return err
	}

	clientRecordChange, err := s.getClientRecordChanges(
		serviceID,
		lastKeyChangeID,
		lastValueChangeIDs,
	)
	if err != nil {
		return err
	}
	// debug.LogJSON("clientRecord Change", clientRecordChange)

	err = s.appDeps.Client.SyncEnvironmentRecord(
		s.context.SelectedSot.Address,
		serviceID,
		localRecordChange,
	)
	if err != nil {
		return err
	}

	if err := s.environmentRecordService.SyncRecordOnReplica(
		sotID,
		serviceDir,
		serviceID,
		clientRecordChange,
		localRecordChange,
	); err != nil {
		return err
	}

	if err := s.environmentRecordService.SetSyncStateToBeLatest(
		sotID,
		serviceID,
		environmentIDs,
	); err != nil {
		return err
	}

	return nil
}
