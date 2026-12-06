package api

import (
	"fmt"
	"net/url"
	"time"

	"github.com/tacenva/tacenva-core/entity"
)

func (c *Client) StartBackup(address string) error {
	if err := c.Post(
		address,
		"/backup",
		nil,
		nil,
	); err != nil {
		return fmt.Errorf("backup: %w", err)
	}

	return nil
}

func (c *Client) GetBackupStatus(
	address string,
) (string, error) {
	var response struct {
		Status string `json:"status"`
	}

	if err := c.Get(
		address,
		"/backup/status",
		&response,
	); err != nil {
		return "", fmt.Errorf("backup: %w", err)
	}

	return response.Status, nil
}

func (c *Client) ListBackupCheckpoints(
	address string,
	startDate *time.Time,
	endDate *time.Time,
) ([]entity.Checkpoint, error) {
	var response []entity.Checkpoint

	path := "/backup/checkpoints"
	query := url.Values{}

	if startDate != nil {
		query.Set("start_date", startDate.Format("2006-01-02"))
	}

	if endDate != nil {
		query.Set("end_date", endDate.Format("2006-01-02"))
	}

	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}

	if err := c.Get(address, path, &response); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}

	return response, nil
}

func (c *Client) DeleteBackupCheckpoint(
	address string,
	checkpointName string,
) error {
	path := "/backup/checkpoints/" + url.PathEscape(checkpointName)

	if err := c.Delete(
		address,
		path,
		nil,
	); err != nil {
		return fmt.Errorf("backup: %w", err)
	}

	return nil
}

// RunBackupRestore prepares a checkpoint for restoration.
func (c *Client) RunBackupRestore(
	address string,
	checkpointName string,
) error {
	path := "/backup/checkpoints/" +
		url.PathEscape(checkpointName) +
		"/restore"

	if err := c.Post(
		address,
		path,
		nil,
		nil,
	); err != nil {
		return fmt.Errorf("backup restore: %w", err)
	}

	return nil
}

// CancelBackupRestore cancels a pending restore.
func (c *Client) CancelBackupRestore(address string) error {
	if err := c.Post(
		address,
		"/backup/restore/cancel",
		nil,
		nil,
	); err != nil {
		return fmt.Errorf("cancel backup restore: %w", err)
	}

	return nil
}
