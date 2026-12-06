package backup

import (
	"time"

	corebackup "github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacenva-core/entity"
	"github.com/tacenva/tacenva-services/app"
)

type Service struct {
	appDeps       *app.Deps
	context       *app.Context
	backupService *corebackup.Service
}

func NewService(
	appDeps *app.Deps,
	context *app.Context,
	backupService *corebackup.Service,
) *Service {
	return &Service{
		appDeps:       appDeps,
		context:       context,
		backupService: backupService,
	}
}

func (s *Service) RunBackup() error {
	if s.context.IsRemote {
		return s.appDeps.Client.StartBackup(
			s.context.SelectedSot.Address,
		)
	}

	if err := s.backupService.Prepare(s.context.AuthorizedUser); err != nil {
		return err
	}

	_, err := s.backupService.StartBackup(s.context.AuthorizedUser)
	return err
}

func (s *Service) GetBackupStatus() (string, error) {
	if s.context.IsRemote {
		return s.appDeps.Client.GetBackupStatus(
			s.context.SelectedSot.Address,
		)
	}

	return s.backupService.GetStatus(s.context.AuthorizedUser)
}

func (s *Service) ListCheckpoints(
	startDate *time.Time,
	endDate *time.Time,
) ([]entity.Checkpoint, error) {
	if s.context.IsRemote {
		return s.appDeps.Client.ListBackupCheckpoints(
			s.context.SelectedSot.Address,
			startDate,
			endDate,
		)
	}

	return s.backupService.List(
		s.context.AuthorizedUser,
		startDate,
		endDate,
	)
}

func (s *Service) DeleteCheckpoint(
	checkpointName string,
) error {
	if s.context.IsRemote {
		return s.appDeps.Client.DeleteBackupCheckpoint(
			s.context.SelectedSot.Address,
			checkpointName,
		)
	}

	return s.backupService.DeleteCheckpoint(
		s.context.AuthorizedUser,
		checkpointName,
	)
}

func (s *Service) RunRestore(
	checkpointName string,
) error {
	if s.context.IsRemote {
		return s.appDeps.Client.RunBackupRestore(
			s.context.SelectedSot.Address,
			checkpointName,
		)
	}

	if err := s.backupService.PrepareRestore(
		s.context.AuthorizedUser,
		checkpointName,
	); err != nil {
		return err
	}

	return s.backupService.StartRestore(s.context.AuthorizedUser)
}

func (s *Service) CancelRestore() error {
	if s.context.IsRemote {
		return s.appDeps.Client.CancelBackupRestore(
			s.context.SelectedSot.Address,
		)
	}

	return s.backupService.CancelRestore(s.context.AuthorizedUser)
}
