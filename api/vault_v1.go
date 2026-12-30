package api

import (
	"fmt"
	"net/url"
	"strconv"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacpasscontract "github.com/tacenva/tacpass-core/contract"
)

func withSyncQuery(
	path string,
	startChangeID string,
	limit int,
) string {
	query := url.Values{}
	query.Set("start_change_id", startChangeID)
	query.Set("limit", strconv.Itoa(limit))

	return path + "?" + query.Encode()
}

func withStartChangeID(
	path string,
	startChangeID string,
) string {
	return withStartQuery(path, "start_change_id", startChangeID)
}

func withStartQuery(
	path string,
	key string,
	value string,
) string {
	query := url.Values{}
	query.Set(key, value)

	return path + "?" + query.Encode()
}

func (c *Client) getVaultChangesV1(
	address string,
	metadata *tacenvacontract.ChangeMetadata,
) (*tacpasscontract.PendingVaultChange, error) {
	var pendingChange tacpasscontract.PendingVaultChange

	if err := c.Get(
		address,
		withSyncQuery(
			"/vault/changes",
			metadata.ChangeID,
			int(metadata.Count),
		),
		&pendingChange,
	); err != nil {
		return nil, err
	}

	pendingChange.Metadata = &tacenvacontract.ChangeMetadata{
		ChangeID: metadata.ChangeID,
		Count:    metadata.Count,
	}

	return &pendingChange, nil
}

func (c *Client) getVaultChangesCountV1(
	address string,
	startChangeID string,
) (*tacenvacontract.ChangeMetadata, error) {
	var metadata tacenvacontract.ChangeMetadata

	if err := c.Get(
		address,
		withStartChangeID("/vault/changes/count", startChangeID),
		&metadata,
	); err != nil {
		return nil, fmt.Errorf("vault: %w", err)
	}

	metadata.ChangeID = startChangeID

	return &metadata, nil
}

func (c *Client) syncVaultV1(
	address string,
	changes *tacpasscontract.PendingVaultChange,
) (*tacpasscontract.PendingVaultChange, error) {
	var successList tacpasscontract.PendingVaultChange

	if err := c.Post(
		address,
		withSyncQuery(
			"/vault/sync",
			changes.Metadata.ChangeID,
			int(changes.Metadata.Count),
		),
		changes,
		&successList,
	); err != nil {
		return nil, err
	}

	successList.Metadata = &tacenvacontract.ChangeMetadata{
		ChangeID: changes.Metadata.ChangeID,
		Count:    changes.Metadata.Count,
	}

	return &successList, nil
}

func (c *Client) getRecordChangesV1(
	address string,
	vaultID string,
	metadata *tacenvacontract.ChangeMetadata,
) (*tacpasscontract.PendingVaultRecordChange, error) {
	var pendingChange tacpasscontract.PendingVaultRecordChange

	path := fmt.Sprintf("/vault/%s/record/changes", vaultID)

	if err := c.Get(
		address,
		withSyncQuery(
			path,
			metadata.ChangeID,
			int(metadata.Count),
		),
		&pendingChange,
	); err != nil {
		return nil, fmt.Errorf("vault: %w", err)
	}

	pendingChange.Metadata = &tacenvacontract.ChangeMetadata{
		ChangeID: metadata.ChangeID,
		Count:    metadata.Count,
	}

	return &pendingChange, nil
}

func (c *Client) getRecordChangesCountV1(
	address string,
	vaultID string,
	startChangeID string,
) (*tacenvacontract.ChangeMetadata, error) {
	var metadata tacenvacontract.ChangeMetadata

	path := fmt.Sprintf(
		"/vault/%s/record/changes/count",
		vaultID,
	)

	if err := c.Get(
		address,
		withStartChangeID(path, startChangeID),
		&metadata,
	); err != nil {
		return nil, fmt.Errorf("vault: %w", err)
	}

	metadata.ChangeID = startChangeID

	return &metadata, nil
}

func (c *Client) syncRecordsV1(
	address string,
	vaultID string,
	changes *tacpasscontract.PendingVaultRecordChange,
) error {
	path := fmt.Sprintf(
		"/vault/%s/record/sync",
		vaultID,
	)

	return c.Post(
		address,
		withSyncQuery(
			path,
			changes.Metadata.ChangeID,
			int(changes.Metadata.Count),
		),
		changes,
		nil,
	)
}
