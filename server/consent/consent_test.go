package consent

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func TestSatisfied(t *testing.T) {
	tests := []struct {
		name         string
		skipApproval bool
		skipClients  []string
		clientID     string
		force        bool
		scopes       []string
		// consents, when non-nil, seeds the user identity a session login leaves behind.
		consents map[string][]string
		want     bool
	}{
		{name: "listed client skips with skipApproval off", skipClients: []string{"o2-client"}, clientID: "o2-client", want: true},
		{name: "unlisted client prompted with skipApproval on", skipApproval: true, skipClients: []string{"o2-client"}, clientID: "dynamic", want: false},
		{name: "listed client prompted when approval is forced", skipClients: []string{"o2-client"}, clientID: "o2-client", force: true, want: false},
		{name: "empty list keeps skipApproval on", skipApproval: true, clientID: "dynamic", want: true},
		{name: "empty list keeps skipApproval off", clientID: "dynamic", want: false},
		{name: "unlisted client first openid-only request prompted", skipClients: []string{"o2-client"}, clientID: "dynamic", scopes: []string{"openid"}, consents: map[string][]string{}, want: false},
		{name: "unlisted client with recorded consent skips", skipClients: []string{"o2-client"}, clientID: "dynamic", consents: map[string][]string{"dynamic": {"email"}}, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := memory.New(slog.New(slog.DiscardHandler))
			if tc.consents != nil {
				require.NoError(t, store.CreateUserIdentity(context.Background(), storage.UserIdentity{UserID: "user", ConnectorID: "mock", Consents: tc.consents}))
			}
			scopes := tc.scopes
			if scopes == nil {
				scopes = []string{"openid", "email"}
			}
			authReq := &storage.AuthRequest{
				ClientID:            tc.clientID,
				ConnectorID:         "mock",
				Scopes:              scopes,
				ForceApprovalPrompt: tc.force,
				Claims:              storage.Claims{UserID: "user"},
			}
			got := Satisfied(context.Background(), store, tc.skipApproval, tc.skipClients, authReq)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestScopesCoveredByConsent(t *testing.T) {
	tests := []struct {
		name      string
		approved  []string
		requested []string
		want      bool
	}{
		{
			name:      "All scopes covered",
			approved:  []string{"email", "profile"},
			requested: []string{"openid", "email", "profile"},
			want:      true,
		},
		{
			name:      "Missing scope",
			approved:  []string{"email"},
			requested: []string{"openid", "email", "groups"},
			want:      false,
		},
		{
			name:      "Only openid scope skipped",
			approved:  []string{},
			requested: []string{"openid"},
			want:      true,
		},
		{
			name:      "offline_access requires consent",
			approved:  []string{},
			requested: []string{"openid", "offline_access"},
			want:      false,
		},
		{
			name:      "offline_access covered by consent",
			approved:  []string{"offline_access"},
			requested: []string{"openid", "offline_access"},
			want:      true,
		},
		{
			name:      "Nil approved",
			approved:  nil,
			requested: []string{"email"},
			want:      false,
		},
		{
			name:      "Empty requested",
			approved:  []string{"email"},
			requested: []string{},
			want:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scopesCoveredByConsent(tc.approved, tc.requested)
			require.Equal(t, tc.want, got)
		})
	}
}

// TestConsentIsolatedBetweenClients verifies that consent given for
// client-A does not satisfy scope check for client-B.
func TestConsentIsolatedBetweenClients(t *testing.T) {
	approvedForA := map[string][]string{"client-a": {"openid", "email"}}

	// client-b should not have consent.
	require.False(t, scopesCoveredByConsent(approvedForA["client-b"], []string{"openid", "email"}),
		"consent for client-a should not cover client-b")

	// client-a should have consent.
	require.True(t, scopesCoveredByConsent(approvedForA["client-a"], []string{"openid", "email"}),
		"consent for client-a should cover client-a's requested scopes")
}
