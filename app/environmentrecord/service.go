package environmentrecord

import (
	"errors"

	"github.com/tacenva/database"
	"github.com/tacenva/tacenva-core/genericerror"
	"github.com/tacenva/tacvars-core/entity"
	"github.com/tacenva/tacvars-core/environmentkey"
	"github.com/tacenva/tacvars-core/environmentvalue"

	"github.com/tacenva/tacenva-services/app"
)

var (
	ErrForbidden = errors.New("Forbidden")
)

const LocalEnvironmentID = environmentvalue.LocalEnvironmentValueFilename

type EnvironmentAccessKeys = map[EnvironmentID][]byte

type Service struct {
	appDeps *app.Deps
	context *app.Context

	environmentkeyService   *environmentkey.LocalService
	environmentvalueService *environmentvalue.LocalService

	serviceID             string
	environmentAccessKeys EnvironmentAccessKeys

	masterKey *string
}

func NewService(
	appDeps *app.Deps,
	context *app.Context,

	environmentkeyService *environmentkey.LocalService,
	environmentvalueService *environmentvalue.LocalService,

	masterKey string,
) *Service {
	return &Service{
		appDeps: appDeps,
		context: context,

		environmentkeyService:   environmentkeyService,
		environmentvalueService: environmentvalueService,

		masterKey: &masterKey,
	}
}

func (s *Service) SetConfig(
	serviceID string,
	unwrappedServiceKey string,
	environmentAccessKeys EnvironmentAccessKeys,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"app deps":              s.appDeps,
		"app deps config":       s.appDeps.Config,
		"context":               s.context,
		"selected sot":          s.context.SelectedSot,
		"service ID":            serviceID,
		"unwrapped service key": unwrappedServiceKey,
	}); err != nil {
		return err
	}
	environmentDir := s.appDeps.Config.EnvironmentDir(
		&s.context.SelectedSot.ID,
		serviceID,
	)

	err := s.environmentkeyService.Local.SetConfig(
		environmentDir,
		s.context.SelectedSot.ID,
		serviceID,
		"environment_key",
		unwrappedServiceKey,
	)

	if errors.Is(err, database.ErrFileNotFound) {
		recordsBlob, fetchErr := s.appDeps.Client.GetEnvironmentKeyBlob(
			s.context.SelectedSot.Address,
			serviceID,
		)
		if fetchErr != nil {
			return fetchErr
		}

		if storeErr := s.environmentkeyService.Local.StoreBlob(recordsBlob); storeErr != nil {
			return storeErr
		}
	} else if err != nil {
		return err
	}

	s.environmentAccessKeys = environmentAccessKeys
	s.serviceID = serviceID
	return nil
}

func (s *Service) setEnvValueServiceConfig(
	environmentID EnvironmentID,
) error {
	environmentDir := s.appDeps.Config.EnvironmentDir(
		&s.context.SelectedSot.ID,
		s.serviceID,
	)

	var accessKey string

	if environmentID == LocalEnvironmentID {
		if s.masterKey == nil || *s.masterKey == "" {
			return ErrForbidden
		}

		accessKey = *s.masterKey
	} else {
		key, ok := s.environmentAccessKeys[environmentID]
		if !ok || len(key) == 0 {
			return ErrForbidden
		}

		accessKey = string(key)
	}

	err := s.environmentvalueService.Local.SetConfig(
		environmentDir,
		s.context.SelectedSot.ID,
		s.serviceID,
		environmentID,
		accessKey,
	)

	if errors.Is(err, database.ErrFileNotFound) {
		recordsBlob, fetchErr := s.appDeps.Client.GetEnvironmentValueBlob(
			s.context.SelectedSot.Address,
			s.serviceID,
			environmentID,
		)
		if fetchErr != nil {
			return fetchErr
		}

		if storeErr := s.environmentvalueService.Local.StoreBlob(recordsBlob); storeErr != nil {
			return storeErr
		}
	} else if err != nil {
		return err
	}

	return nil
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
	// debug.LogJSON("value records", valueRecords)
	return s.environmentvalueService.Local.Save(
		valueRecords,
		nil,
		"local",
	)
}

func (s *Service) Save(
	records *[]EnvironmentRecord,
) error {
	environmentkeyRecords := make(
		environmentkey.KeyItems,
		0,
		len(*records),
	)

	environmentvalueRecords := make(
		map[EnvironmentID]environmentvalue.ValueItems,
	)

	for _, record := range *records {
		environmentkeyRecords = append(
			environmentkeyRecords,
			record.KeyItem,
		)
	}

	// debug.LogJSON("records before save", records)

	if err := s.saveKeyRecords(&environmentkeyRecords); err != nil {
		return err
	}

	// debug.LogJSON("records after save", records)

	for _, record := range *records {
		if record.ValueItems == nil {
			continue
		}

		for environmentID, valueRecord := range *record.ValueItems {
			valueRecord.Object.ID = record.KeyItem.Object.ID

			environmentvalueRecords[environmentID] = append(
				environmentvalueRecords[environmentID],
				&valueRecord,
			)
		}
	}

	for environmentID, valueRecords := range environmentvalueRecords {
		if err := s.setEnvValueServiceConfig(environmentID); err != nil {
			return err
		}

		if err := s.saveValueRecords(&valueRecords); err != nil {
			return err
		}
	}

	return nil
}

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
}
