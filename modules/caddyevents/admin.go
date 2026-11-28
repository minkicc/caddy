package caddyevents

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/caddyserver/caddy/v2"
)

func init() {
	caddy.RegisterModule(AdminAPI{})
}

// AdminAPI exposes an endpoint for emitting configured Caddy events.
type AdminAPI struct {
	events *App
}

// CaddyModule returns the Caddy module information.
func (AdminAPI) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "admin.api.events",
		New: func() caddy.Module { return new(AdminAPI) },
	}
}

// Provision prepares the admin API.
func (a *AdminAPI) Provision(ctx caddy.Context) error {
	events, err := ctx.AppIfConfigured("events")
	if err != nil {
		return fmt.Errorf("loading events app for admin API: %w", err)
	}
	a.events = events.(*App)
	return nil
}

// Routes returns the admin routes for the events app.
func (a *AdminAPI) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{
		{
			Pattern: "/events/emit",
			Handler: caddy.AdminHandlerFunc(a.handleEmit),
		},
	}
}

func (a *AdminAPI) handleEmit(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		return caddy.APIError{
			HTTPStatus: http.StatusMethodNotAllowed,
			Err:        fmt.Errorf("method not allowed: %s", r.Method),
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var request struct {
		Name string         `json:"name"`
		Data map[string]any `json:"data"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return caddy.APIError{
			HTTPStatus: http.StatusBadRequest,
			Err:        fmt.Errorf("decoding event request: %w", err),
		}
	}
	if request.Name == "" {
		return caddy.APIError{
			HTTPStatus: http.StatusBadRequest,
			Err:        fmt.Errorf("event name is required"),
		}
	}
	event := a.events.Emit(caddy.Context{Context: r.Context()}, request.Name, request.Data)
	if event.Aborted != nil {
		return caddy.APIError{
			HTTPStatus: http.StatusConflict,
			Err:        fmt.Errorf("event was aborted: %w", event.Aborted),
		}
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(map[string]any{
		"id":   event.ID().String(),
		"name": event.Name(),
	})
}

// Interface guards
var (
	_ caddy.Provisioner = (*AdminAPI)(nil)
	_ caddy.AdminRouter = (*AdminAPI)(nil)
)
