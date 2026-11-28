package directory

import (
	"context"
	"net/http"
)

// SCIMUser represents a SCIM 2.0 User resource.
type SCIMUser struct {
	Schemas    []string `json:"schemas,omitempty"`
	ID         string   `json:"id,omitempty"`
	ExternalID string   `json:"externalId,omitempty"`
	UserName   string   `json:"userName"`
	Active     bool     `json:"active"`
	Name       *struct {
		GivenName  string `json:"givenName,omitempty"`
		FamilyName string `json:"familyName,omitempty"`
		Formatted  string `json:"formatted,omitempty"`
	} `json:"name,omitempty"`
	Emails []struct {
		Value   string `json:"value"`
		Type    string `json:"type,omitempty"`
		Primary bool   `json:"primary,omitempty"`
	} `json:"emails,omitempty"`
}

// CreateSCIMUser provisions a user via SCIM 2.0 (/scim/v2/Users).
func (c *Client) CreateSCIMUser(ctx context.Context, user SCIMUser) (*SCIMUser, error) {
	if len(user.Schemas) == 0 {
		user.Schemas = []string{"urn:ietf:params:scim:schemas:core:2.0:User"}
	}
	var out SCIMUser
	if err := c.doJSON(ctx, http.MethodPost, "/scim/v2/Users", user, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeactivateSCIMUser disables a user via SCIM 2.0 PATCH.
func (c *Client) DeactivateSCIMUser(ctx context.Context, scimUserID string) error {
	patch := map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{
			{"op": "replace", "path": "active", "value": false},
		},
	}
	return c.doJSON(ctx, http.MethodPatch, "/scim/v2/Users/"+scimUserID, patch, nil)
}
