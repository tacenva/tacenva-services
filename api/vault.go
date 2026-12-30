package api

import (
	"errors"
	"fmt"
	"net/http"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
	tacpasscontract "github.com/tacenva/tacpass-core/contract"
)

var ErrV2RequiresQuery = errors.New("v2 requires QUERY")

type httpStatusError interface {
	StatusCode() int
}

func shouldFallbackToV1(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, ErrV2RequiresQuery) {
		return true
	}

	return err.Error() == "Method Not Allowed"
}

func (c *Client) fallbackToV1() {
	c.SetConfig(c.token, "v1")
}

func (c *Client) GetVaultChanges(
	address string,
	metadata *tacenvacontract.ChangeMetadata,
) (*tacpasscontract.PendingVaultChange, error) {
	if c.apiVersion == "v1" {
		return c.getVaultChangesV1(address, metadata)
	}

	var pendingChange tacpasscontract.PendingVaultChange

	if err := c.Query(address, "/vault/changes", metadata, &pendingChange); err != nil {
		if !shouldFallbackToV1(err) {
			return nil, fmt.Errorf("vault: %w", err)
		}

		c.fallbackToV1()
		return c.getVaultChangesV1(address, metadata)
	}

	return &pendingChange, nil
}

func (c *Client) GetVaultChangesCount(
	address string,
	startChangeID string,
) (*tacenvacontract.ChangeMetadata, error) {
	if c.apiVersion == "v1" {
		return c.getVaultChangesCountV1(address, startChangeID)
	}

	var metadata tacenvacontract.ChangeMetadata

	if err := c.Query(
		address,
		"/vault/changes/count",
		&tacenvacontract.ChangeMetadata{
			ChangeID: startChangeID,
		},
		&metadata,
	); err != nil {
		if !shouldFallbackToV1(err) {
			return nil, fmt.Errorf("vault: %w", err)
		}

		c.fallbackToV1()
		return c.getVaultChangesCountV1(address, startChangeID)
	}

	return &metadata, nil
}

func (c *Client) SyncVault(
	address string,
	changes *tacpasscontract.PendingVaultChange,
) (*tacpasscontract.PendingVaultChange, error) {
	if c.apiVersion == "v1" {
		return c.syncVaultV1(address, changes)
	}

	var successList tacpasscontract.PendingVaultChange

	if err := c.Post(
		address,
		"/vault/sync",
		changes,
		&successList,
	); err != nil {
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
	metadata *tacenvacontract.ChangeMetadata,
) (*tacpasscontract.PendingVaultRecordChange, error) {
	if c.apiVersion == "v1" {
		return c.getRecordChangesV1(address, vaultID, metadata)
	}

	var pendingChange tacpasscontract.PendingVaultRecordChange
	path := fmt.Sprintf("/vault/%s/record/changes", vaultID)

	if err := c.Query(address, path, metadata, &pendingChange); err != nil {
		if !shouldFallbackToV1(err) {
			return nil, fmt.Errorf("vault: %w", err)
		}

		c.fallbackToV1()
		return c.getRecordChangesV1(address, vaultID, metadata)
	}

	return &pendingChange, nil
}

func (c *Client) GetRecordChangesCount(
	address string,
	vaultID string,
	startChangeID string,
) (*tacenvacontract.ChangeMetadata, error) {
	if c.apiVersion == "v1" {
		return c.getRecordChangesCountV1(address, vaultID, startChangeID)
	}

	var metadata tacenvacontract.ChangeMetadata
	path := fmt.Sprintf("/vault/%s/record/changes/count", vaultID)

	if err := c.Query(
		address,
		path,
		&tacenvacontract.ChangeMetadata{
			ChangeID: startChangeID,
		},
		&metadata,
	); err != nil {
		if !shouldFallbackToV1(err) {
			return nil, fmt.Errorf("vault: %w", err)
		}

		c.fallbackToV1()
		return c.getRecordChangesCountV1(address, vaultID, startChangeID)
	}

	return &metadata, nil
}

func (c *Client) SyncRecords(
	address string,
	vaultID string,
	changes *tacpasscontract.PendingVaultRecordChange,
) error {
	if c.apiVersion == "v1" {
		return c.syncRecordsV1(address, vaultID, changes)
	}

	path := fmt.Sprintf("/vault/%s/record/sync", vaultID)

	return c.Post(
		address,
		path,
		changes,
		nil,
	)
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
		return nil, fmt.Errorf("vault: %w", err)
	}

	return accessGroups, nil
}
