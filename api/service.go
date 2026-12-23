package api

import (
	"fmt"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	tacvarscontract "github.com/tacenva/tacvars-core/contract"
)

func (c *Client) GetServiceChanges(
	address string,
	changeMetadata *tacenvacontract.ChangeMetadata,
) (*tacvarscontract.PendingServiceChange, error) {
	var pendingChange tacvarscontract.PendingServiceChange
	path := "/service/changes"

	if err := c.Query(
		address,
		path,
		changeMetadata,
		&pendingChange,
	); err != nil {
		return nil, fmt.Errorf(
			"service: %w",
			err,
		)
	}

	return &pendingChange, nil
}

func (c *Client) GetServiceChangesCount(
	address string,
	startChangeID string,
) (*tacenvacontract.ChangeMetadata, error) {
	var changeMetadata tacenvacontract.ChangeMetadata
	path := "/service/changes/count"

	if err := c.Query(
		address,
		path,
		&tacenvacontract.ChangeMetadata{
			ChangeID: startChangeID,
		},
		&changeMetadata,
	); err != nil {
		return nil, fmt.Errorf(
			"service: %w",
			err,
		)
	}

	return &changeMetadata, nil
}

func (c *Client) SyncService(
	address string,
	changes any,
) (*tacvarscontract.PendingServiceChange, error) {
	path := "/service/sync"

	var successList tacvarscontract.PendingServiceChange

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

func (c *Client) GetServiceAllAccessGroup(
	address string,
) ([]tacenvaentity.AccessGroup, error) {
	var accessGroups []tacenvaentity.AccessGroup

	if err := c.Get(
		address,
		"/service/access-groups",
		&accessGroups,
	); err != nil {
		return nil, fmt.Errorf(
			"service: %w",
			err,
		)
	}

	return accessGroups, nil
}
