package connector

import (
	"context"

	"github.com/conductorone/baton-hashicorp-vault/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	rsTypes "github.com/conductorone/baton-sdk/pkg/types/resource"
)

type groupBuilder struct {
	resourceType *v2.ResourceType
	client       *client.HCPClient
}

func (g *groupBuilder) ResourceType(ctx context.Context) *v2.ResourceType {
	return groupResourceType
}

func (g *groupBuilder) List(ctx context.Context, parentResourceID *v2.ResourceId, opts rsTypes.SyncOpAttrs) ([]*v2.Resource, *rsTypes.SyncOpResults, error) {
	var (
		err error
		rv  []*v2.Resource
	)

	bag, cursor, err := getCursorToken(&opts.PageToken, groupResourceType)
	if err != nil {
		return nil, nil, err
	}

	// Vault's group LIST endpoint does not paginate, so fetch the full list
	// and return it one sorted page at a time.
	groups, _, err := g.client.ListAllGroups(ctx)
	if err != nil {
		return nil, nil, err
	}

	ids := make([]string, 0, len(groups.Data.KeyInfo))
	for id := range groups.Data.KeyInfo {
		ids = append(ids, id)
	}

	page, nextCursor := pageAfter(sortedUnique(ids), cursor, pageSize(&opts.PageToken))
	for _, groupId := range page {
		ur, err := groupResource(ctx, &client.APIResource{
			ID:   groupId,
			Name: groups.Data.KeyInfo[groupId].Name,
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

func (g *groupBuilder) Entitlements(_ context.Context, _ *v2.Resource, _ rsTypes.SyncOpAttrs) ([]*v2.Entitlement, *rsTypes.SyncOpResults, error) {
	return nil, nil, nil
}

func (g *groupBuilder) Grants(_ context.Context, _ *v2.Resource, _ rsTypes.SyncOpAttrs) ([]*v2.Grant, *rsTypes.SyncOpResults, error) {
	return nil, nil, nil
}

func newGroupBuilder(c *client.HCPClient) *groupBuilder {
	return &groupBuilder{
		resourceType: groupResourceType,
		client:       c,
	}
}
