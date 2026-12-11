package connector

import (
	"context"

	"github.com/conductorone/baton-hashicorp-vault/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	rsTypes "github.com/conductorone/baton-sdk/pkg/types/resource"
)

type entityBuilder struct {
	resourceType *v2.ResourceType
	client       *client.HCPClient
}

func (e *entityBuilder) ResourceType(ctx context.Context) *v2.ResourceType {
	return entityResourceType
}

func (e *entityBuilder) List(ctx context.Context, parentResourceID *v2.ResourceId, opts rsTypes.SyncOpAttrs) ([]*v2.Resource, *rsTypes.SyncOpResults, error) {
	var (
		err error
		rv  []*v2.Resource
	)

	bag, cursor, err := getCursorToken(&opts.PageToken, entityResourceType)
	if err != nil {
		return nil, nil, err
	}

	// Vault's entity LIST endpoint does not paginate, so fetch the full list
	// and return it one sorted page at a time.
	entities, _, err := e.client.ListAllEntities(ctx)
	if err != nil {
		return nil, nil, err
	}

	ids := make([]string, 0, len(entities.Data.KeyInfo))
	for id := range entities.Data.KeyInfo {
		ids = append(ids, id)
	}

	page, nextCursor := pageAfter(sortedUnique(ids), cursor, pageSize(&opts.PageToken))
	for _, entityId := range page {
		ur, err := entityResource(ctx, &client.APIResource{
			ID:   entityId,
			Name: entities.Data.KeyInfo[entityId].Name,
		})
		if err != nil {
			return nil, nil, err
		}

		rv = append(rv, ur)
	}

	if err = bag.Next(nextCursor); err != nil {
		return nil, nil, err
	}

	nextPageToken, err := bag.Marshal()
	if err != nil {
		return nil, nil, err
	}

	return rv, &rsTypes.SyncOpResults{NextPageToken: nextPageToken}, nil
}

func (e *entityBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ rsTypes.SyncOpAttrs) ([]*v2.Entitlement, *rsTypes.SyncOpResults, error) {
	return nil, nil, nil
}

func (e *entityBuilder) Grants(_ context.Context, _ *v2.Resource, _ rsTypes.SyncOpAttrs) ([]*v2.Grant, *rsTypes.SyncOpResults, error) {
	return nil, nil, nil
}

func newEntityBuilder(c *client.HCPClient) *entityBuilder {
	return &entityBuilder{
		resourceType: entityResourceType,
		client:       c,
	}
}
