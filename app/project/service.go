package project

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tacenva/tacenva-services/app"
	"github.com/tacenva/tacenva-services/app/sourceoftruth"

	"github.com/tacenva/tacenva-core/genericerror"
	"github.com/tacenva/tacenva-core/util/keyring"
	"github.com/tacenva/tacvars-core/contract"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	operationsentity "github.com/tacenva/tacenva-services/entity"
	tacvarsentity "github.com/tacenva/tacvars-core/entity"
	projectcore "github.com/tacenva/tacvars-core/project"
)

var (
	ErrForbidden = errors.New("Forbidden")
)

type Service struct {
	appDeps *app.Deps
	context *app.Context

	projectService *projectcore.Service
}

func NewService(
	appDeps *app.Deps,
	context *app.Context,
	projectService *projectcore.Service,
	sotService *sourceoftruth.Service,
) *Service {
	return &Service{
		appDeps:        appDeps,
		context:        context,
		projectService: projectService,
	}
}

func (s *Service) List() ([]tacvarsentity.Project, bool, error) {
	var (
		projectList []tacvarsentity.Project
		err         error
	)

	if !s.context.IsRemote {
		projectList, err = s.projectService.Sot.List(
			s.context.AuthorizedUser,
		)
		if err != nil {
			return nil, false, err
		}

		return projectList, false, nil
	}

	// debug.LogJSON("selected sot", s.context.SelectedSot)

	projectList, err = s.projectService.Replica.List(
		s.context.SelectedSot.AccessGroup.ID,
	)
	if err != nil {
		return nil, false, err
	}

	if !s.appDeps.Client.IsReachable(
		s.context.SelectedSot.Address,
	) {
		return projectList, false, nil
	}

	switch s.context.SelectedSot.SyncMode {
	case operationsentity.SyncModeAuto:
		err = s.SyncProject()

		return projectList, err != nil, err

	case operationsentity.SyncModeManual:
		lastChangeID, err := s.projectService.GetSyncLatestChangeID(
			s.context.SelectedSot.ID,
		)
		if err != nil {
			return projectList, false, err
		}

		replicaChangeMetadata, err := s.projectService.Replica.GetChangeCount(
			s.context.SelectedSot.ID,
			lastChangeID,
		)
		if err != nil {
			return projectList, false, err
		}

		if replicaChangeMetadata == nil {
			return projectList, false, fmt.Errorf(
				"replica change count is nil",
			)
		}

		// sotChangeCount, err := s.appDeps.Client.GetProjectChangesCount(
		// 	s.context.SelectedSot.Address,
		// 	lastChangeID,
		// )
		// if err != nil {
		// 	return projectList, false, err
		// }

		// needSync := (replicaChangeMetadata.Count + sotChangeCount.Count) > 0
		needSync := true

		return projectList, needSync, nil

	default:
		return nil, false, nil
	}
}

func collectUniqueGroupIDs(changeDataList map[string]contract.ProjectChangeData) []string {
	groupIDSet := make(map[string]struct{})

	for projectID := range changeDataList {
		groupIDs := changeDataList[projectID].Project.GroupIDs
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

func (s *Service) getReplicaProjectChanges(
	lastChangeID string,
) (*contract.PendingProjectChange, error) {
	replicaChangeMetadata, err := s.projectService.Replica.GetChangeCount(
		s.context.SelectedSot.ID,
		lastChangeID,
	)
	if err != nil {
		return nil, err
	}

	if replicaChangeMetadata.Count == 0 {
		return nil, nil
	}

	return s.projectService.Replica.GetChangesAfter(
		s.context.SelectedSot.ID,
		replicaChangeMetadata,
	)
}

func (s *Service) getSotProjectChanges(
	lastChangeID string,
) (*contract.PendingProjectChange, *tacenvacontract.ChangeMetadata, error) {
	// changeMetadata, err := s.appDeps.Client.GetProjectChangesCount(
	// 	s.context.SelectedSot.Address,
	// 	lastChangeID,
	// )
	// if err != nil {
	// 	return nil, nil, err
	// }

	// if changeMetadata.Count == 0 {
	// 	return nil, changeMetadata, nil
	// }

	// pendingChanges, err := s.appDeps.Client.GetProjectChanges(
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

	projectDir := s.appDeps.Config.ProjectDir()

	entries, err := os.ReadDir(projectDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to read replica project directory: %w", err)
	}

	for _, entry := range entries {
		path := filepath.Join(projectDir, entry.Name())

		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf(
				"failed to remove replica project data %q: %w",
				entry.Name(),
				err,
			)
		}
	}

	if err := os.MkdirAll(projectDir, 0700); err != nil {
		return fmt.Errorf("failed to recreate replica project directory: %w", err)
	}

	if err := s.projectService.ResetSync(
		s.context.SelectedSot.ID,
	); err != nil {
		return err
	}

	return s.SyncProject()
}

func (s *Service) SyncProject() error {
	if !s.context.IsRemote {
		return nil
	}

	lastChangeID, err := s.projectService.GetSyncLatestChangeID(s.context.SelectedSot.ID)
	if err != nil {
		return err
	}

	replicaChanges, err := s.getReplicaProjectChanges(lastChangeID)
	if err != nil {
		return err
	}

	sotChanges, _, err := s.getSotProjectChanges(lastChangeID)
	if err != nil {
		return err
	}

	// sotChanges, sotChangeMetadata, err := s.getSotProjectChanges(lastChangeID)
	// if err != nil {
	// 	return err
	// }

	var appliedOnSot *contract.PendingProjectChange
	if replicaChanges != nil {
		groupIDs := collectUniqueGroupIDs(replicaChanges.ProjectChangeDataList)
		publicKeyOfGroups, err := s.appDeps.Client.PublicKeyOfGroups(
			s.context.SelectedSot.Address,
			groupIDs,
		)
		if err != nil {
			return err
		}
		writerGroupKeyPair := s.context.SelectedSot.AccessGroup.KeyPair
		for projectID := range replicaChanges.ProjectChangeDataList {
			projectChangeData := replicaChanges.ProjectChangeDataList[projectID]
			projectData := projectChangeData.Project
			if len(projectData.GroupIDs) == 0 {
				continue
			}

			unwrappedProjectKey, err := writerGroupKeyPair.Open(projectData.WrappedKey)
			if err != nil {
				return err
			}

			for _, groupID := range projectData.GroupIDs {
				publicKey := publicKeyOfGroups[groupID]
				keyPairOfAccessGroup := keyring.FromPublicKey(publicKey)

				wrappedProjectKey, err := keyPairOfAccessGroup.Seal(unwrappedProjectKey)
				if err != nil {
					return err
				}
				access := tacvarsentity.ProjectAccess{
					ProjectID:         projectID,
					AccessGroupID:     groupID,
					WrappedProjectKey: wrappedProjectKey,
				}
				projectChangeData.ProjectAccessList = append(projectChangeData.ProjectAccessList, access)
			}

			projectChangeData.Project.WrappedKey = ""
			replicaChanges.ProjectChangeDataList[projectID] = projectChangeData
		}

		// appliedOnSot, err = s.appDeps.Client.SyncProject(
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

			projectID := change.EntityID
			recordBlob, err := s.projectService.Replica.GetRecordBlob(projectID)
			if err != nil {
				return err
			}

			if err := s.appDeps.Client.StoreRecordBlob(
				s.context.SelectedSot.Address,
				projectID,
				recordBlob,
			); err != nil {
				return err
			}
		}
	}

	if err := s.projectService.Replica.Sync(
		s.context.SelectedSot.ID,
		s.context.SelectedSot.AccessGroup.ID,
		replicaChanges,
		sotChanges,
	); err != nil {
		return err
	}

	return s.projectService.SetSyncStateToBeLatest(s.context.SelectedSot.ID)
}

func (s *Service) CreateProject(
	projectName string,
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
		err := s.projectService.Sot.Create(
			s.context.AuthorizedUser,
			&tacvarsentity.Project{
				Name:     projectName,
				GroupIDs: groupIDs,
			},
			&syncChangeID,
		)
		if err != nil {
			return err
		}

		return err
	}

	err := s.projectService.Replica.Create(
		&tacvarsentity.Project{
			Name:     projectName,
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
		err = s.SyncProject()
	}

	return err
}

func (s *Service) UpdateProject(
	projectData *tacvarsentity.Project,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"project":                  projectData,
		"project id":               projectData.ID,
		"project name":             projectData.Name,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	var (
		syncChangeID string
	)

	if !s.context.IsRemote {
		wrappedProjectKey, err := s.GetWrappedProjectKey(projectData.ID)
		if err != nil {
			return err
		}

		unwrappedProjectKey, err := s.context.SelectedSot.AccessGroup.KeyPair.Open(wrappedProjectKey)

		err = s.projectService.Sot.Update(
			s.context.AuthorizedUser,
			projectData,
			unwrappedProjectKey,
			&syncChangeID,
		)

		return err
	}

	err := s.projectService.Replica.Update(
		projectData,
		s.context.SelectedSot.ID,
		&syncChangeID,
	)
	if err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		if err = s.SyncProject(); err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) DeleteProject(
	projectData *tacvarsentity.Project,
) error {
	if err := genericerror.ValidateRequired(map[string]any{
		"project":                  projectData,
		"project id":               projectData.ID,
		"project name":             projectData.Name,
		"context":                  s.context,
		"selected source of truth": s.context.SelectedSot,
	}); err != nil {
		return err
	}

	var (
		syncChangeID string
	)

	if !s.context.IsRemote {
		err := s.projectService.Sot.Delete(
			s.context.AuthorizedUser,
			projectData.ID,
			s.context.SelectedSot.ID,
			&syncChangeID,
		)

		return err
	}

	err := s.projectService.Replica.Delete(
		projectData.ID,
		s.context.SelectedSot.ID,
		&syncChangeID,
	)
	if err != nil {
		return err
	}

	if s.context.SelectedSot.SyncMode == operationsentity.SyncModeAuto {
		err = s.SyncProject()
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) GetWrappedProjectKey(
	projectID string,
) (string, error) {
	if !s.context.IsRemote {
		return s.projectService.Sot.GetWrappedKey(
			s.context.AuthorizedUser,
			projectID,
		)
	}

	return s.projectService.Replica.GetWrappedKey(projectID)
}

func (s *Service) AllAccessGroup(refresh bool) ([]tacenvaentity.AccessGroup, error) {
	currentGroup, err := s.projectService.AllAccessGroup(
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

		err = s.projectService.SyncGroups(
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
