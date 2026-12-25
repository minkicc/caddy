package caddyevents

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestAdminAPIEmitsEvent(t *testing.T) {
	api := &AdminAPI{events: &App{logger: zap.NewNop()}}
	request := httptest.NewRequest(http.MethodPost, "/events/emit",
		strings.NewReader(`{"name":"cert_obtained","data":{"identifier":"example.com"}}`))
	response := httptest.NewRecorder()

	if err := api.handleEmit(response, request); err != nil {
		t.Fatalf("handleEmit failed: %v", err)
	}
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if !strings.Contains(response.Body.String(), `"name":"cert_obtained"`) {
		t.Fatalf("response = %s", response.Body.String())
	}
}

func TestAdminAPIRejectsUnsupportedMethod(t *testing.T) {
	api := &AdminAPI{events: &App{logger: zap.NewNop()}}
	request := httptest.NewRequest(http.MethodGet, "/events/emit", nil)
	response := httptest.NewRecorder()

	err := api.handleEmit(response, request)
	if err == nil {
		t.Fatal("expected an error for GET request")
	}
}
