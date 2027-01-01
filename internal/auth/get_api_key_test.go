package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name      string
		headers   http.Header
		wantKey   string
		wantError error
	}{
		{
			name:      "no authorization header",
			headers:   http.Header{},
			wantKey:   "",
			wantError: ErrNoAuthHeaderIncluded,
		},
		{
			name: "valid header",
			headers: http.Header{
				"Authorization": []string{"ApiKey my-secret-key"},
			},
			wantKey:   "my-secret-key",
			wantError: nil,
		},
		{
			name: "malformed header missing key",
			headers: http.Header{
				"Authorization": []string{"ApiKey"},
			},
			wantKey:   "",
			wantError: errors.New("malformed authorization header"),
		},
		{
			name: "malformed header wrong scheme",
			headers: http.Header{
				"Authorization": []string{"Bearer my-secret-key"},
			},
			wantKey:   "",
			wantError: errors.New("malformed authorization header"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := GetAPIKey(tt.headers)

			if key != tt.wantKey {
				t.Errorf("GetAPIKey() key = %q, want %q", key, tt.wantKey)
			}

			if tt.wantError == nil {
				if err != nil {
					t.Errorf("GetAPIKey() unexpected error = %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("GetAPIKey() expected error %q, got nil", tt.wantError)
				} else if err.Error() != tt.wantError.Error() {
					t.Errorf("GetAPIKey() error = %q, want %q", err, tt.wantError)
				}
			}
		})
	}
}
