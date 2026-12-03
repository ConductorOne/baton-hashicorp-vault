package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/conductorone/baton-hashicorp-vault/pkg/client"
	"github.com/stretchr/testify/require"
)

// notFoundHandler simulates a Vault instance where every path returns 404.
var notFoundHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotFound)
})

// newTestClient creates a real HCPClient pointed at the given test server.
// A bearer token is pre-set so New() skips AppRole login.
func newTestClient(t *testing.T, handler http.Handler) *client.HCPClient {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	hcpClient := client.NewClient()
	hcpClient.WithBearerToken("test-token")
	err := hcpClient.WithAddress(srv.URL)
	require.NoError(t, err)

	cli, err := client.New(context.Background(), hcpClient)
	require.NoError(t, err)
	return cli
}

// LIST endpoints: Vault returns 404 when the engine is mounted but empty.
// The client must convert that into an empty result, not an error.

func TestGetSecrets_404_ReturnsEmpty(t *testing.T) {
	cli := newTestClient(t, notFoundHandler)
	result, err := cli.GetSecrets(context.Background(), client.KvEndpoint)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Empty(t, result.Data.Keys)
}

func TestGetUsers_404_ReturnsEmpty(t *testing.T) {
	cli := newTestClient(t, notFoundHandler)
	result, err := cli.GetUsers(context.Background())
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Empty(t, result.Data.Keys)
}

func TestGetRoles_404_ReturnsEmpty(t *testing.T) {
	cli := newTestClient(t, notFoundHandler)
	result, err := cli.GetRoles(context.Background())
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Empty(t, result.Data.Keys)
}

func TestListAllGroups_404_ReturnsEmpty(t *testing.T) {
	cli := newTestClient(t, notFoundHandler)
	result, _, err := cli.ListAllGroups(context.Background())
	require.NoError(t, err)
	require.NotNil(t, result)
}

func TestListAllEntities_404_ReturnsEmpty(t *testing.T) {
	cli := newTestClient(t, notFoundHandler)
	result, _, err := cli.ListAllEntities(context.Background())
	require.NoError(t, err)
	require.NotNil(t, result)
}

// System/single-resource endpoints: 404 means the resource genuinely does not
// exist and must be returned as an error, not silently converted to an empty result.

func TestGetUser_404_ReturnsError(t *testing.T) {
	cli := newTestClient(t, notFoundHandler)
	result, err := cli.GetUser(context.Background(), "nonexistent")
	require.Error(t, err)
	require.True(t, errors.Is(err, client.ErrNotFound))
	require.Nil(t, result)
}

func TestGetPolicies_404_ReturnsError(t *testing.T) {
	cli := newTestClient(t, notFoundHandler)
	result, _, err := cli.ListAllPolicies(context.Background())
	require.Error(t, err)
	require.True(t, errors.Is(err, client.ErrNotFound))
	require.Nil(t, result)
}

func TestListAllAuthenticationMethods_404_ReturnsError(t *testing.T) {
	cli := newTestClient(t, notFoundHandler)
	result, _, err := cli.ListAllAuthenticationMethods(context.Background())
	require.Error(t, err)
	require.True(t, errors.Is(err, client.ErrNotFound))
	require.Nil(t, result)
}

// Namespaces: Vault Enterprise resolves the AppRole mount, the issued token and
// every synced object relative to X-Vault-Namespace, so the header must be on
// the login request and on every request after it.

type recordedRequest struct {
	method    string
	path      string
	namespace string
}

func namespaceRecorder(t *testing.T) (http.Handler, func() []recordedRequest) {
	t.Helper()
	var (
		mu   sync.Mutex
		reqs []recordedRequest
	)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqs = append(reqs, recordedRequest{method: r.Method, path: r.URL.Path, namespace: r.Header.Get(client.NamespaceHeaderName)})
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/login") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"auth":{"client_token":"ns-token","lease_duration":3600}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	return h, func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), reqs...)
	}
}

func newConfiguredClient(t *testing.T, handler http.Handler, configure func(*client.HCPClient)) *client.HCPClient {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	hcpClient := client.NewClient()
	require.NoError(t, hcpClient.WithAddress(srv.URL))
	configure(hcpClient)

	cli, err := client.New(context.Background(), hcpClient)
	require.NoError(t, err)
	return cli
}

func TestNamespace_SentOnEveryRequest(t *testing.T) {
	handler, recorded := namespaceRecorder(t)
	cli := newConfiguredClient(t, handler, func(c *client.HCPClient) {
		c.WithBearerToken("test-token")
		c.WithNamespace("/admin/team1/")
	})

	_, err := cli.GetUsers(context.Background())
	require.NoError(t, err)

	reqs := recorded()
	require.NotEmpty(t, reqs)
	for _, r := range reqs {
		require.Equal(t, "admin/team1", r.namespace, "%s %s", r.method, r.path)
	}
}

func TestNamespace_NotSentWhenEmpty(t *testing.T) {
	handler, recorded := namespaceRecorder(t)
	cli := newConfiguredClient(t, handler, func(c *client.HCPClient) {
		c.WithBearerToken("test-token")
	})

	_, err := cli.GetUsers(context.Background())
	require.NoError(t, err)

	for _, r := range recorded() {
		require.Empty(t, r.namespace, "%s %s", r.method, r.path)
	}
}

func TestAppRoleLogin_UsesNamespaceAndMountPath(t *testing.T) {
	tests := []struct {
		name      string
		mountPath string
		wantPath  string
	}{
		{name: "default mount", mountPath: "", wantPath: "/v1/auth/approle/login"},
		{name: "custom mount", mountPath: "/c1-approle/", wantPath: "/v1/auth/c1-approle/login"},
		{name: "nested mount", mountPath: "teams/c1", wantPath: "/v1/auth/teams/c1/login"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler, recorded := namespaceRecorder(t)
			newConfiguredClient(t, handler, func(c *client.HCPClient) {
				c.WithAppRole("role", "secret")
				c.WithNamespace("admin/team-a")
				require.NoError(t, c.WithAppRoleMountPath(tt.mountPath))
			})

			reqs := recorded()
			require.NotEmpty(t, reqs)
			login := reqs[0]
			require.Equal(t, http.MethodPost, login.method)
			require.Equal(t, tt.wantPath, login.path)
			require.Equal(t, "admin/team-a", login.namespace)
			for _, r := range reqs[1:] {
				require.Equal(t, "admin/team-a", r.namespace, "%s %s", r.method, r.path)
			}
		})
	}
}

func TestWithAppRoleMountPath_RejectsParentSegments(t *testing.T) {
	for _, p := range []string{"..", "../sys", "teams/../../sys", "teams/.."} {
		require.Error(t, client.NewClient().WithAppRoleMountPath(p), p)
	}
	require.NoError(t, client.NewClient().WithAppRoleMountPath("teams/c1..prod"))
}

// enableStores must not create the default "approle" mount when login uses a
// custom one. Vault answers 400 on GET sys/auth/<path> when nothing is mounted.
func TestEnableStores_SkipsDefaultAppRoleWithCustomMount(t *testing.T) {
	tests := []struct {
		name          string
		mountPath     string
		wantAppRoleOp bool
	}{
		{name: "default mount", mountPath: "", wantAppRoleOp: true},
		{name: "explicit default mount", mountPath: "approle", wantAppRoleOp: true},
		{name: "custom mount", mountPath: "c1-approle", wantAppRoleOp: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu   sync.Mutex
				seen []string
			)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if strings.HasSuffix(r.URL.Path, "/login") {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"auth":{"client_token":"t","lease_duration":3600}}`))
					return
				}
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/sys/") {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"errors":["no mount"]}`))
					return
				}
				w.WriteHeader(http.StatusNoContent)
			})
			newConfiguredClient(t, handler, func(c *client.HCPClient) {
				c.WithAppRole("role", "secret")
				require.NoError(t, c.WithAppRoleMountPath(tt.mountPath))
			})

			mu.Lock()
			defer mu.Unlock()
			touched := false
			for _, s := range seen {
				if strings.HasSuffix(s, " /v1/sys/auth/approle") {
					touched = true
				}
			}
			require.Equal(t, tt.wantAppRoleOp, touched, "requests: %v", seen)
			require.Contains(t, seen, "GET /v1/sys/auth/userpass", "other stores must still be checked")
		})
	}
}
