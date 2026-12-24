package api

import (
	"fmt"
	"net/http"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	tacpasscontract "github.com/tacenva/tacpass-core/contract"
)

func (c *Client) GetVaultChanges(
	address string,
	changeMetadata *tacenvacontract.ChangeMetadata,
) (*tacpasscontract.PendingVaultChange, error) {
	var pendingChange tacpasscontract.PendingVaultChange
	path := "/vault/changes"

	if err := c.Query(
		address,
		path,
		changeMetadata,
		&pendingChange,
	); err != nil {
		return nil, fmt.Errorf(
			"vault: %w",
			err,
		)
	}

	return &pendingChange, nil
}

func (c *Client) GetVaultChangesCount(
	address string,
	startChangeID string,
) (*tacenvacontract.ChangeMetadata, error) {
	var changeMetadata tacenvacontract.ChangeMetadata
	path := "/vault/changes/count"

	if err := c.Query(
		address,
		path,
		&tacenvacontract.ChangeMetadata{
			ChangeID: startChangeID,
		},
		&changeMetadata,
	); err != nil {
		return nil, fmt.Errorf(
			"vault: %w",
			err,
		)
	}

	return &changeMetadata, nil
}

func (c *Client) SyncVault(
	address string,
	changes any,
) (*tacpasscontract.PendingVaultChange, error) {
	path := "/vault/sync"

	var successList tacpasscontract.PendingVaultChange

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

func (c *Client) GetVaultRecordBlob(
	address string,
	vaultID string,
) ([]byte, error) {
	path := fmt.Sprintf(
		"/vault/%s/record/blob",
		vaultID,
	)

	return c.doRaw(
		http.MethodGet,
		address,
		path,
		nil,
	)
}

func (c *Client) StoreVaultRecordBlob(
	address string,
	vaultID string,
	data []byte,
) error {
	path := fmt.Sprintf(
		"/vault/%s/record/blob",
		vaultID,
	)

	_, err := c.doRaw(
		http.MethodPost,
		address,
		path,
		data,
	)

	return err
}

func (c *Client) GetRecordChanges(
	address string,
	vaultID string,
	changeMetadata *tacenvacontract.ChangeMetadata,
) (*tacpasscontract.PendingVaultRecordChange, error) {
	var pendingChange tacpasscontract.PendingVaultRecordChange
	path := fmt.Sprintf(
		"/vault/%s/record/changes",
		vaultID,
	)

	if err := c.Query(
		address,
		path,
		changeMetadata,
		&pendingChange,
	); err != nil {
		return nil, fmt.Errorf(
			"vault: %w",
			err,
		)
	}

	return &pendingChange, nil
}

func (c *Client) GetRecordChangesCount(
	address string,
	vaultID string,
	startChangeID string,
) (*tacenvacontract.ChangeMetadata, error) {
	var changeMetadata tacenvacontract.ChangeMetadata
	path := fmt.Sprintf(
		"/vault/%s/record/changes/count",
		vaultID,
	)

	if err := c.Query(
		address,
		path,
		&tacenvacontract.ChangeMetadata{
			ChangeID: startChangeID,
		},
		&changeMetadata,
	); err != nil {
		return nil, fmt.Errorf(
			"vault: %w",
			err,
		)
	}

	return &changeMetadata, nil
}

func (c *Client) SyncRecords(
	address string,
	vaultID string,
	changes any,
) error {
	path := fmt.Sprintf(
		"/vault/%s/record/sync",
		vaultID,
	)

	err := c.Post(
		address,
		path,
		changes,
		nil,
	)
	if err != nil {
		return err
	}

	return nil
}

func (c *Client) GetVaultAllAccessGroup(
	address string,
) ([]tacenvaentity.AccessGroup, error) {
	var accessGroups []tacenvaentity.AccessGroup

	if err := c.Get(
		address,
		"/vault/access-groups",
		&accessGroups,
	); err != nil {
		return nil, fmt.Errorf(
			"vault: %w",
			err,
		)
	}

	return accessGroups, nil
}
