package backup

import (
	"errors"
	"time"

	corebackup "github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacenva-core/entity"
	"github.com/tacenva/tacenva-services/app"
)

var (
	ErrForbidden = errors.New("Forbidden")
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

	if err := s.backupService.Prepare(); err != nil {
		return err
	}

	_, err := s.backupService.StartBackup()
	return err
}

func (s *Service) GetBackupStatus() (string, error) {
	if s.context.IsRemote {
		return s.appDeps.Client.GetBackupStatus(
			s.context.SelectedSot.Address,
		)
	}

	return s.backupService.GetStatus()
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

	return s.backupService.List(startDate, endDate)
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

	return s.backupService.DeleteCheckpoint(checkpointName)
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

	if err := s.backupService.PrepareRestore(checkpointName); err != nil {
		return err
	}

	return s.backupService.StartRestore()
}

func (s *Service) CancelRestore() error {
	if s.context.IsRemote {
		return s.appDeps.Client.CancelBackupRestore(
			s.context.SelectedSot.Address,
		)
	}

	return s.backupService.CancelRestore()
}
