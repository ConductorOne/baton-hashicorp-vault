package connector

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"

	"github.com/conductorone/baton-hashicorp-vault/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
)

func userResource(_ context.Context, user *client.APIResource, parentResourceID *v2.ResourceId) (*v2.Resource, error) {
	userStatus := v2.UserTrait_Status_STATUS_ENABLED
	profile := map[string]interface{}{
		"user_id":    user.ID,
		"user_name":  user.Name,
		"mount_type": user.MountType,
	}

	userTraits := []rs.UserTraitOption{
		rs.WithUserProfile(profile),
		rs.WithStatus(userStatus),
	}

	ret, err := rs.NewUserResource(
		user.Name,
		userResourceType,
		user.ID,
		userTraits,
		rs.WithParentResourceID(parentResourceID))
	if err != nil {
		return nil, err
	}

	return ret, nil
}

func roleResource(_ context.Context, role *client.APIResource) (*v2.Resource, error) {
	profile := map[string]interface{}{
		"id":         role.ID,
		"name":       role.Name,
		"mount_type": role.MountType,
	}

	roleTraitOptions := []rs.RoleTraitOption{
		rs.WithRoleProfile(profile),
	}

	resource, err := rs.NewRoleResource(role.Name, roleResourceType, role.ID, roleTraitOptions)
	if err != nil {
		return nil, err
	}

	return resource, nil
}

func policyResource(_ context.Context, policy *client.APIResource) (*v2.Resource, error) {
	var opts []rs.ResourceOption
	profile := map[string]interface{}{
		"id":         policy.ID,
		"name":       policy.Name,
		"mount_type": policy.MountType,
	}

	policyTraitOptions := []rs.AppTraitOption{
		rs.WithAppProfile(profile),
	}
	opts = append(opts, rs.WithAppTrait(policyTraitOptions...))
	resource, err := rs.NewResource(
		policy.Name,
		policyResourceType,
		policy.ID,
		opts...,
	)
	if err != nil {
		return nil, err
	}

	return resource, nil
}

func secretResource(_ context.Context, secret *client.APIResource) (*v2.Resource, error) {
	var opts []rs.ResourceOption
	profile := map[string]interface{}{
		"id":         secret.ID,
		"name":       secret.Name,
		"mount_type": secret.MountType,
	}

	policyTraitOptions := []rs.AppTraitOption{
		rs.WithAppProfile(profile),
	}
	opts = append(opts, rs.WithAppTrait(policyTraitOptions...))
	resource, err := rs.NewResource(
		secret.Name,
		secretResourceType,
		secret.ID,
		opts...,
	)
	if err != nil {
		return nil, err
	}

	return resource, nil
}

func groupResource(_ context.Context, group *client.APIResource) (*v2.Resource, error) {
	profile := map[string]interface{}{
		"group_name": group.Name,
		"group_id":   group.ID,
	}

	groupTraitOptions := []rs.GroupTraitOption{
		rs.WithGroupProfile(profile),
	}

	resource, err := rs.NewGroupResource(
		group.Name,
		groupResourceType,
		group.ID,
		groupTraitOptions,
	)

	if err != nil {
		return nil, err
	}

	return resource, nil
}

func unmarshalSkipToken(token *pagination.Token) (int32, *pagination.Bag, error) {
	b := &pagination.Bag{}
	err := b.Unmarshal(token.Token)
	if err != nil {
		return 0, nil, fmt.Errorf("baton-hashicorp-vault: failed to unmarshal pagination token: %w", err)
	}
	current := b.Current()
	skip := int32(0)
	if current != nil && current.Token != "" {
		skip64, err := strconv.ParseInt(current.Token, 10, 32)
		if err != nil {
			return 0, nil, fmt.Errorf("baton-hashicorp-vault: invalid skip token %q: %w", current.Token, err)
		}
		skip = int32(skip64)
	}
	return skip, b, nil
}

func removeIndex(s []string, index int) []string {
	return append(s[:index], s[index+1:]...)
}

func getToken(pToken *pagination.Token, resourceType *v2.ResourceType) (*pagination.Bag, int, error) {
	var pageToken int
	_, bag, err := unmarshalSkipToken(pToken)
	if err != nil {
		return bag, 0, err
	}

	if bag.Current() == nil {
		bag.Push(pagination.PageState{
			ResourceTypeID: resourceType.Id,
		})
	}

	if bag.Current().Token != "" {
		pageToken, err = strconv.Atoi(bag.Current().Token)
		if err != nil {
			return bag, 0, fmt.Errorf("baton-hashicorp-vault: invalid page token %q: %w", bag.Current().Token, err)
		}
	}

	return bag, pageToken, nil
}

func authMethodResource(_ context.Context, secret *client.APIResource) (*v2.Resource, error) {
	var opts []rs.ResourceOption
	profile := map[string]interface{}{
		"id":   secret.ID,
		"name": secret.Name,
	}

	policyTraitOptions := []rs.AppTraitOption{
		rs.WithAppProfile(profile),
	}
	opts = append(opts, rs.WithAppTrait(policyTraitOptions...))
	resource, err := rs.NewResource(
		secret.Name,
		authMethodResourceType,
		secret.ID,
		opts...,
	)
	if err != nil {
		return nil, err
	}

	return resource, nil
}

func entityResource(_ context.Context, entity *client.APIResource) (*v2.Resource, error) {
	var opts []rs.ResourceOption
	profile := map[string]interface{}{
		"id":   entity.ID,
		"name": entity.Name,
	}

	policyTraitOptions := []rs.AppTraitOption{
		rs.WithAppProfile(profile),
	}
	opts = append(opts, rs.WithAppTrait(policyTraitOptions...))
	resource, err := rs.NewResource(
		entity.Name,
		entityResourceType,
		entity.ID,
		opts...,
	)
	if err != nil {
		return nil, err
	}

	return resource, nil
}

func removeTrailingSlash(strPath string) string {
	regex := regexp.MustCompile(`/`)
	return regex.ReplaceAllString(strPath, "")
}

// listPageSize caps how many resources a single List call returns for
// resource types whose Vault LIST endpoint has no server-side pagination.
// Returning everything in one page can exceed the 4 MB gRPC message limit
// between the sync runner and the connector on large Vault instances.
const listPageSize = 1000

// getCursorToken returns the pagination bag for resourceType and the opaque
// cursor stored in its current page state ("" on the first page).
func getCursorToken(pToken *pagination.Token, resourceType *v2.ResourceType) (*pagination.Bag, string, error) {
	bag := &pagination.Bag{}
	if err := bag.Unmarshal(pToken.Token); err != nil {
		return nil, "", fmt.Errorf("baton-hashicorp-vault: failed to unmarshal pagination token: %w", err)
	}

	if bag.Current() == nil {
		bag.Push(pagination.PageState{
			ResourceTypeID: resourceType.Id,
		})
	}

	return bag, bag.Current().Token, nil
}

// pageSize returns the requested page size, bounded by listPageSize.
func pageSize(pToken *pagination.Token) int {
	if pToken != nil && pToken.Size > 0 && pToken.Size < listPageSize {
		return pToken.Size
	}
	return listPageSize
}

// pageAfter returns up to size keys that sort strictly after the cursor,
// and the cursor for the next page ("" when this is the last page).
// keys must be sorted and free of duplicates. Keying the cursor on the last
// returned value, rather than a numeric offset, keeps a key from being
// skipped or returned twice when items are added or removed between pages.
func pageAfter(keys []string, after string, size int) ([]string, string) {
	start := 0
	if after != "" {
		start = sort.Search(len(keys), func(i int) bool { return keys[i] > after })
	}

	end := min(start+size, len(keys))
	page := keys[start:end]
	if end >= len(keys) || len(page) == 0 {
		return page, ""
	}

	return page, page[len(page)-1]
}

// sortedUnique returns a sorted copy of keys with duplicates and empty keys
// removed. An empty key would collide with pageAfter's "" cursor, which means
// both "first page" and "no more pages".
func sortedUnique(keys []string) []string {
	out := slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return k == "" })
	slices.Sort(out)
	return slices.Compact(out)
}
