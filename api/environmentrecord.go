package api

import (
	"fmt"
	"net/http"

	tacvarscontract "github.com/tacenva/tacvars-core/contract"
)

func (c *Client) GetEnvironmentRecordChanges(
	address string,
	changeMetadata *tacvarscontract.EnvironmentRecordChangeMetadata,
) (*tacvarscontract.PendingEnvironmentRecordChange, error) {
	var pendingChange tacvarscontract.PendingEnvironmentRecordChange
	path := "/environment-record/changes"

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
	changeMetadata *tacvarscontract.EnvironmentRecordChangeMetadata,
) error {
	path := "/environment-record/changes/count"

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
	changes any,
) (*tacvarscontract.PendingEnvironmentRecordChange, error) {
	path := "/environment-record/sync"

	var successList tacvarscontract.PendingEnvironmentRecordChange

	err := c.Post(
		address,
		path,
		changes,
		&successList,
	)
	if err != nil {
		return nil, err
	}

	return &successList, nil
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
