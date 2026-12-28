package api

import (
	"fmt"
	"net/http"

	tacvarscontract "github.com/tacenva/tacvars-core/contract"
)

func (c *Client) GetEnvironmentRecordChanges(
	address string,
	serviceID string,
	changeMetadata *tacvarscontract.EnvironmentRecordChangeMetadata,
) (*tacvarscontract.PendingEnvironmentRecordChange, error) {
	var pendingChange tacvarscontract.PendingEnvironmentRecordChange
	path := fmt.Sprintf(
		"/environment-record/%s/changes",
		serviceID,
	)

	if err := c.Query(
		address,
		path,
		changeMetadata,
		&pendingChange,
	); err != nil {
		return nil, fmt.Errorf(
			"environment: %w",
			err,
		)
	}

	return &pendingChange, nil
}

func (c *Client) PopulateEnvironmentRecordChangeCount(
	address string,
	serviceID string,
	changeMetadata *tacvarscontract.EnvironmentRecordChangeMetadata,
) error {
	path := fmt.Sprintf(
		"/environment-record/%s/changes/count",
		serviceID,
	)

	if err := c.Query(
		address,
		path,
		changeMetadata,
		&changeMetadata,
	); err != nil {
		return fmt.Errorf(
			"environment: %w",
			err,
		)
	}

	return nil
}

func (c *Client) SyncEnvironmentRecord(
	address string,
	serviceID string,
	changes any,
) error {
	path := fmt.Sprintf(
		"/environment-record/%s/sync",
		serviceID,
	)

	return c.Post(
		address,
		path,
		changes,
		nil,
	)
}

func (c *Client) GetEnvironmentKeyBlob(
	address string,
	serviceID string,
) ([]byte, error) {
	path := fmt.Sprintf(
		"/environment-record/%s/key/blob",
		serviceID,
	)

	return c.doRaw(
		http.MethodGet,
		address,
		path,
		nil,
	)
}

func (c *Client) StoreEnvironmentKeyBlob(
	address string,
	serviceID string,
	data []byte,
) error {
	path := fmt.Sprintf(
		"/environment-record/%s/key/blob",
		serviceID,
	)

	_, err := c.doRaw(
		http.MethodPost,
		address,
		path,
		data,
	)

	return err
}

func (c *Client) GetEnvironmentValueBlob(
	address string,
	serviceID string,
	environmentID string,
) ([]byte, error) {
	path := fmt.Sprintf(
		"/environment-record/%s/value/%s/blob",
		serviceID,
		environmentID,
	)

	return c.doRaw(
		http.MethodGet,
		address,
		path,
		nil,
	)
}

func (c *Client) StoreEnvironmentValueBlob(
	address string,
	serviceID string,
	environmentID string,
	data []byte,
) error {
	path := fmt.Sprintf(
		"/environment-record/%s/value/%s/blob",
		serviceID,
		environmentID,
	)

	_, err := c.doRaw(
		http.MethodPost,
		address,
		path,
		data,
	)

	return err
}
