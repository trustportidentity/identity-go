package directory

import (
	"strings"
)

// NormalizeOptions configures company vs alternative email separation during normalization.
type NormalizeOptions struct {
	CompanyDomain string
	CompanyName   string
}

// CiveHubUser represents a user record exported from CiveHub Account Services.
type CiveHubUser struct {
	ID               string `json:"id"`
	Email            string `json:"email"`
	AlternativeEmail string `json:"alternative_email,omitempty"`
	DisplayName      string `json:"display_name,omitempty"`
	FirstName        string `json:"first_name,omitempty"`
	LastName         string `json:"last_name,omitempty"`
	Role             string `json:"role,omitempty"`
	Department       string `json:"department,omitempty"`
	JobTitle         string `json:"job_title,omitempty"`
	Phone            string `json:"phone,omitempty"`
	Suspended        bool   `json:"suspended,omitempty"`
}

// GoogleWorkspaceUser represents a user from Google Admin SDK Directory API (admin.directory_v1).
type GoogleWorkspaceUser struct {
	ID            string `json:"id"`
	PrimaryEmail  string `json:"primaryEmail"`
	RecoveryEmail string `json:"recoveryEmail,omitempty"`
	Suspended     bool   `json:"suspended,omitempty"`
	OrgUnitPath   string `json:"orgUnitPath,omitempty"`
	Name          struct {
		GivenName  string `json:"givenName,omitempty"`
		FamilyName string `json:"familyName,omitempty"`
		FullName   string `json:"fullName,omitempty"`
	} `json:"name"`
	Emails []struct {
		Address string `json:"address"`
		Primary bool   `json:"primary,omitempty"`
		Type    string `json:"type,omitempty"`
	} `json:"emails,omitempty"`
	Phones []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary,omitempty"`
	} `json:"phones,omitempty"`
	Organizations []struct {
		Name       string `json:"name,omitempty"`
		Title      string `json:"title,omitempty"`
		Department string `json:"department,omitempty"`
		Primary    bool   `json:"primary,omitempty"`
	} `json:"organizations,omitempty"`
}

// FromCiveHubDirectory normalizes CiveHub Account Services users into TrustPort Directory records.
func FromCiveHubDirectory(users []CiveHubUser, opts NormalizeOptions) []Record {
	records := make([]Record, 0, len(users))
	for _, u := range users {
		email := strings.ToLower(strings.TrimSpace(u.Email))
		if email == "" {
			continue
		}
		fn, ln := splitName(u.FirstName, u.LastName, u.DisplayName)
		status := "active"
		if u.Suspended {
			status = "disabled"
		}
		attrs := map[string]any{}
		if alt := strings.ToLower(strings.TrimSpace(u.AlternativeEmail)); alt != "" && alt != email {
			attrs["alternative_email"] = alt
		}
		if u.DisplayName != "" {
			attrs["display_name"] = strings.TrimSpace(u.DisplayName)
		}
		if u.Role != "" {
			attrs["source_role"] = strings.TrimSpace(u.Role)
		}
		if u.Department != "" {
			attrs["department"] = strings.TrimSpace(u.Department)
		}
		if u.JobTitle != "" {
			attrs["job_title"] = strings.TrimSpace(u.JobTitle)
		}
		if opts.CompanyName != "" {
			attrs["company_name"] = strings.TrimSpace(opts.CompanyName)
		}

		records = append(records, Record{
			ExternalID: strings.TrimSpace(u.ID),
			Username:   email,
			Email:      email,
			FirstName:  fn,
			LastName:   ln,
			Phone:      strings.TrimSpace(u.Phone),
			Status:     status,
			Attributes: attrs,
		})
	}
	return records
}

// FromGoogleWorkspaceUsers normalizes Google Workspace Directory users into TrustPort Directory records.
func FromGoogleWorkspaceUsers(users []GoogleWorkspaceUser, opts NormalizeOptions) []Record {
	records := make([]Record, 0, len(users))
	for _, u := range users {
		email := strings.ToLower(strings.TrimSpace(u.PrimaryEmail))
		if email == "" {
			continue
		}
		fn, ln := splitName(u.Name.GivenName, u.Name.FamilyName, u.Name.FullName)
		status := "active"
		if u.Suspended {
			status = "disabled"
		}
		attrs := map[string]any{}
		alt := strings.ToLower(strings.TrimSpace(u.RecoveryEmail))
		if alt == "" {
			for _, e := range u.Emails {
				addr := strings.ToLower(strings.TrimSpace(e.Address))
				if !e.Primary && addr != "" && addr != email {
					alt = addr
					break
				}
			}
		}
		if alt != "" && alt != email {
			attrs["alternative_email"] = alt
		}
		if u.Name.FullName != "" {
			attrs["display_name"] = strings.TrimSpace(u.Name.FullName)
		}
		if u.OrgUnitPath != "" {
			attrs["org_unit"] = u.OrgUnitPath
		}
		if opts.CompanyName != "" {
			attrs["company_name"] = strings.TrimSpace(opts.CompanyName)
		}
		for _, org := range u.Organizations {
			if org.Primary || len(u.Organizations) == 1 {
				if org.Department != "" {
					attrs["department"] = org.Department
				}
				if org.Title != "" {
					attrs["job_title"] = org.Title
				}
				if org.Name != "" && attrs["company_name"] == nil {
					attrs["company_name"] = org.Name
				}
				break
			}
		}
		phone := ""
		for _, p := range u.Phones {
			if p.Primary || phone == "" {
				phone = strings.TrimSpace(p.Value)
			}
		}

		records = append(records, Record{
			ExternalID: strings.TrimSpace(u.ID),
			Username:   email,
			Email:      email,
			FirstName:  fn,
			LastName:   ln,
			Phone:      phone,
			Status:     status,
			Attributes: attrs,
		})
	}
	return records
}

func splitName(first, last, display string) (string, string) {
	fn := strings.TrimSpace(first)
	ln := strings.TrimSpace(last)
	if fn == "" && display != "" {
		parts := strings.Fields(strings.TrimSpace(display))
		if len(parts) > 0 {
			fn = parts[0]
		}
		if len(parts) > 1 && ln == "" {
			ln = strings.Join(parts[1:], " ")
		}
	}
	return fn, ln
}
