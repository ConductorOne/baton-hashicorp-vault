package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/conductorone/baton-hashicorp-vault/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	rsTypes "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// maxGRPCMessageSize is baton-sdk's default gRPC receive limit between the
// sync runner and the connector.
const maxGRPCMessageSize = 4 * 1024 * 1024

func TestPageAfter(t *testing.T) {
	keys := []string{"a", "b", "c", "d", "e"}

	page, next := pageAfter(keys, "", 2)
	require.Equal(t, []string{"a", "b"}, page)
	require.Equal(t, "b", next)

	page, next = pageAfter(keys, next, 2)
	require.Equal(t, []string{"c", "d"}, page)
	require.Equal(t, "d", next)

	page, next = pageAfter(keys, next, 2)
	require.Equal(t, []string{"e"}, page)
	require.Empty(t, next)

	// An exact final page ends pagination rather than returning an empty page.
	page, next = pageAfter(keys[:4], "b", 2)
	require.Equal(t, []string{"c", "d"}, page)
	require.Empty(t, next)

	// A cursor that was deleted between pages resumes at the next key.
	page, next = pageAfter([]string{"a", "c", "d"}, "b", 2)
	require.Equal(t, []string{"c", "d"}, page)
	require.Empty(t, next)

	page, next = pageAfter(nil, "", 2)
	require.Empty(t, page)
	require.Empty(t, next)

	// Empty keys are dropped so they can't be mistaken for the "done" cursor.
	keys = sortedUnique([]string{"", "b", "a", "b", ""})
	require.Equal(t, []string{"a", "b"}, keys)
	page, next = pageAfter(keys, "", 1)
	require.Equal(t, []string{"a"}, page)
	require.Equal(t, "a", next)
}

func TestListNullBody(t *testing.T) {
	cli := newVaultTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sys/policy", "/v1/identity/entity/id", "/v1/identity/group/id":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("null"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	// A null body must fail the sync, not report zero resources: C1 would
	// read an empty list as every policy, entity or group being deleted.
	for _, l := range []lister{newPolicyBuilder(cli), newEntityBuilder(cli), newGroupBuilder(cli)} {
		rv, _, err := l.List(context.Background(), nil, rsTypes.SyncOpAttrs{})
		require.ErrorContains(t, err, "empty response body")
		require.Empty(t, rv)
	}
}

func newVaultTestClient(t *testing.T, handler http.Handler) *client.HCPClient {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	hcpClient := client.NewClient()
	hcpClient.WithBearerToken("test-token")
	require.NoError(t, hcpClient.WithAddress(srv.URL))

	cli, err := client.New(context.Background(), hcpClient)
	require.NoError(t, err)
	return cli
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	require.NoError(t, json.NewEncoder(w).Encode(v))
}

type lister interface {
	List(ctx context.Context, parentResourceID *v2.ResourceId, opts rsTypes.SyncOpAttrs) ([]*v2.Resource, *rsTypes.SyncOpResults, error)
}

// listAll drives List to completion and checks every page stays well under
// the gRPC limit and that no resource is returned twice.
func listAll(t *testing.T, l lister) []string {
	t.Helper()
	var (
		ids   []string
		seen  = map[string]bool{}
		token = ""
		pages = 0
	)
	for {
		rv, res, err := l.List(context.Background(), nil, rsTypes.SyncOpAttrs{
			PageToken: pagination.Token{Token: token},
		})
		require.NoError(t, err)
		pages++
		require.Less(t, pages, 100, "pagination did not terminate")
		require.LessOrEqual(t, len(rv), listPageSize)

		size := proto.Size(&v2.ResourcesServiceListResourcesResponse{List: rv, NextPageToken: res.NextPageToken})
		require.Less(t, size, maxGRPCMessageSize/2)

		for _, r := range rv {
			id := r.GetId().GetResource()
			require.False(t, seen[id], "resource %q returned twice", id)
			seen[id] = true
			ids = append(ids, id)
		}
		if res.NextPageToken == "" {
			return ids
		}
		token = res.NextPageToken
	}
}

func TestPolicyBuilderListPaginates(t *testing.T) {
	const total = 11706
	policies := make([]string, 0, total)
	for i := total - 1; i >= 0; i-- {
		// Long names push the single-page response past the 4 MB limit.
		policies = append(policies, fmt.Sprintf("team-%05d-%0300d", i, i))
	}

	cli := newVaultTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sys/policy" {
			writeJSON(t, w, map[string]any{"data": map[string]any{"policies": policies}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	ids := listAll(t, newPolicyBuilder(cli))
	require.Len(t, ids, total)
	require.ElementsMatch(t, policies, ids)
}

func TestEntityBuilderListPaginates(t *testing.T) {
	const total = 11829
	keyInfo := make(map[string]map[string]string, total)
	for i := 0; i < total; i++ {
		keyInfo[fmt.Sprintf("%08x-0000-0000-0000-000000000000", i)] = map[string]string{
			"name": fmt.Sprintf("entity_%d", i),
		}
	}

	cli := newVaultTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/identity/entity/id" {
			writeJSON(t, w, map[string]any{"data": map[string]any{"key_info": keyInfo}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	ids := listAll(t, newEntityBuilder(cli))
	require.Len(t, ids, total)
	for _, id := range ids {
		require.Contains(t, keyInfo, id)
	}
}

func TestGroupBuilderListPaginates(t *testing.T) {
	const total = 11829
	keyInfo := make(map[string]map[string]string, total)
	for i := 0; i < total; i++ {
		keyInfo[fmt.Sprintf("%08x-0000-0000-0000-000000000000", i)] = map[string]string{
			"name": fmt.Sprintf("group_%d", i),
		}
	}

	cli := newVaultTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/identity/group/id" {
			writeJSON(t, w, map[string]any{"data": map[string]any{"key_info": keyInfo}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	ids := listAll(t, newGroupBuilder(cli))
	require.Len(t, ids, total)
	for _, id := range ids {
		require.Contains(t, keyInfo, id)
	}
}
