package api

import (
	"fmt"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacvarscontract "github.com/tacenva/tacvars-core/contract"
)

func (c *Client) GetEnvironmentChanges(
	address string,
	changeMetadata *tacenvacontract.ChangeMetadata,
) (*tacvarscontract.PendingEnvironmentChange, error) {
	var pendingChange tacvarscontract.PendingEnvironmentChange
	path := "/environment/changes"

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

func (c *Client) GetEnvironmentChangesCount(
	address string,
	startChangeID string,
) (*tacenvacontract.ChangeMetadata, error) {
	var changeMetadata tacenvacontract.ChangeMetadata
	path := "/environment/changes/count"

	if err := c.Query(
		address,
		path,
		&tacenvacontract.ChangeMetadata{
			ChangeID: startChangeID,
		},
		&changeMetadata,
	); err != nil {
		return nil, fmt.Errorf(
			"environment: %w",
			err,
		)
	}

	return &changeMetadata, nil
}

func (c *Client) SyncEnvironment(
	address string,
	changes any,
) (*tacvarscontract.PendingEnvironmentChange, error) {
	path := "/environment/sync"

	var successList tacvarscontract.PendingEnvironmentChange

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
