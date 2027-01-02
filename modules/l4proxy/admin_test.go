package l4proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

func TestAdminUpstreamsRoute(t *testing.T) {
	module := adminUpstreams{}
	routes := module.Routes()
	if len(routes) != 1 {
		t.Fatalf("routes = %d, want 1", len(routes))
	}
	if routes[0].Pattern != "/layer4/proxy/upstreams" {
		t.Errorf("route pattern = %q, want /layer4/proxy/upstreams", routes[0].Pattern)
	}
	if module.CaddyModule().ID != "admin.api.layer4_proxy" {
		t.Errorf("module ID = %q, want admin.api.layer4_proxy", module.CaddyModule().ID)
	}
}

func TestAdminUpstreamsReportsPeerStatus(t *testing.T) {
	const address = "admin-test.invalid:12345"
	p := &peer{dialAddr: address}
	peers.LoadOrStore(address, p)
	t.Cleanup(func() { _, _ = peers.Delete(address) })

	if err := p.countConn(2); err != nil {
		t.Fatalf("countConn: %v", err)
	}
	if err := p.countFail(3); err != nil {
		t.Fatalf("countFail: %v", err)
	}
	if _, err := p.setHealthy(false); err != nil {
		t.Fatalf("setHealthy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/layer4/proxy/upstreams", nil)
	rec := httptest.NewRecorder()
	if err := (adminUpstreams{}).handleUpstreams(rec, req); err != nil {
		t.Fatalf("handleUpstreams: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}

	var results []upstreamStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &results); err != nil {
		t.Fatalf("decoding response: %v", err)
	}

	var found *upstreamStatus
	for i := range results {
		if results[i].Address == address {
			found = &results[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("upstream %q not found in %+v", address, results)
	}
	if found.NumRequests != 2 {
		t.Errorf("num_requests = %d, want 2", found.NumRequests)
	}
	if found.Fails != 3 {
		t.Errorf("fails = %d, want 3", found.Fails)
	}
	if found.Healthy {
		t.Error("healthy = true, want false")
	}
}

func TestAdminUpstreamsRejectsNonGET(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/layer4/proxy/upstreams", nil)
	rec := httptest.NewRecorder()
	err := (adminUpstreams{}).handleUpstreams(rec, req)
	apiErr, ok := err.(caddy.APIError)
	if !ok {
		t.Fatalf("error = %T %v, want caddy.APIError", err, err)
	}
	if apiErr.HTTPStatus != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", apiErr.HTTPStatus)
	}
}
