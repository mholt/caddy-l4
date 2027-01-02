// Copyright 2026 Matthew Holt
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package l4proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"github.com/caddyserver/caddy/v2"
)

func init() {
	caddy.RegisterModule(adminUpstreams{})
}

// adminUpstreams provides the /layer4/proxy/upstreams endpoint on the Caddy
// admin API, exposing the current status of the layer4 proxy upstream peers.
type adminUpstreams struct{}

// upstreamStatus holds the status of a particular upstream peer.
type upstreamStatus struct {
	Address     string `json:"address"`
	NumRequests int    `json:"num_requests"`
	Fails       int    `json:"fails"`
	Healthy     bool   `json:"healthy"`
}

// CaddyModule returns the Caddy module information.
func (adminUpstreams) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "admin.api.layer4_proxy",
		New: func() caddy.Module { return new(adminUpstreams) },
	}
}

// Routes returns a route for the /layer4/proxy/upstreams endpoint.
func (adminUpstreams) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{
		{
			Pattern: "/layer4/proxy/upstreams",
			Handler: caddy.AdminHandlerFunc(adminUpstreams{}.handleUpstreams),
		},
	}
}

// handleUpstreams reports the status of the layer4 proxy upstream peers.
func (adminUpstreams) handleUpstreams(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet {
		return caddy.APIError{
			HTTPStatus: http.StatusMethodNotAllowed,
			Err:        fmt.Errorf("method not allowed"),
		}
	}

	results := []upstreamStatus{}
	var rangeErr error

	peers.Range(func(key, val any) bool {
		address, ok := key.(string)
		if !ok {
			rangeErr = caddy.APIError{
				HTTPStatus: http.StatusInternalServerError,
				Err:        fmt.Errorf("could not type assert upstream address"),
			}
			return false
		}

		peer, ok := val.(*peer)
		if !ok {
			rangeErr = caddy.APIError{
				HTTPStatus: http.StatusInternalServerError,
				Err:        fmt.Errorf("could not type assert upstream peer"),
			}
			return false
		}

		results = append(results, upstreamStatus{
			Address:     address,
			NumRequests: peer.getNumConns(),
			Fails:       int(peer.fails.Load()),
			Healthy:     peer.healthy(),
		})
		return true
	})

	if rangeErr != nil {
		return rangeErr
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Address < results[j].Address
	})

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(results); err != nil {
		return caddy.APIError{
			HTTPStatus: http.StatusInternalServerError,
			Err:        err,
		}
	}

	return nil
}

// Interface guards
var (
	_ caddy.Module      = (*adminUpstreams)(nil)
	_ caddy.AdminRouter = (*adminUpstreams)(nil)
)
