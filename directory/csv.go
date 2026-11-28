package directory

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
)

// CSVOptions configures safe CSV directory parsing.
type CSVOptions struct {
	CompanyDomain string
	CompanyName   string
}

// sanitizeCSVCell neutralizes spreadsheet formula-injection prefixes (=, +, -, @, tab, cr).
func sanitizeCSVCell(v string) string {
	v = strings.TrimSpace(v)
	for len(v) > 0 && (v[0] == '=' || v[0] == '+' || v[0] == '-' || v[0] == '@' || v[0] == '\t' || v[0] == '\r') {
		v = strings.TrimSpace(v[1:])
	}
	return v
}

// ParseSafeCSV parses a CSV directory export, stripping formula-injection payloads and validating headers.
func ParseSafeCSV(r io.Reader, opts CSVOptions) ([]Record, error) {
	cr := csv.NewReader(r)
	cr.TrimLeadingSpace = true
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("parse csv: %w", err)
	}
	if len(rows) < 2 {
		return nil, fmt.Errorf("csv must include a header row and at least one record")
	}

	colIdx := make(map[string]int, len(rows[0]))
	for i, h := range rows[0] {
		colIdx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	if _, ok := colIdx["email"]; !ok {
		return nil, fmt.Errorf("csv header must contain an 'email' column")
	}

	get := func(row []string, keys ...string) string {
		for _, k := range keys {
			if idx, ok := colIdx[k]; ok && idx < len(row) {
				if val := sanitizeCSVCell(row[idx]); val != "" {
					return val
				}
			}
		}
		return ""
	}

	companyDomain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(opts.CompanyDomain), "@"))
	records := make([]Record, 0, len(rows)-1)
	for i, row := range rows[1:] {
		email := strings.ToLower(get(row, "email", "company_email", "work_email"))
		if email == "" {
			continue
		}
		if companyDomain != "" && !strings.HasSuffix(email, "@"+companyDomain) {
			return nil, fmt.Errorf("row %d: email %q does not belong to company domain %q", i+2, email, companyDomain)
		}
		altEmail := strings.ToLower(get(row, "alternative_email", "personal_email", "recovery_email"))
		fn, ln := splitName(get(row, "first_name", "firstname"), get(row, "last_name", "lastname"), get(row, "display_name", "name", "full_name"))
		extID := get(row, "external_id", "id")
		if extID == "" {
			extID = email
		}
		status := strings.ToLower(get(row, "status"))
		if status != "disabled" {
			status = "active"
		}

		attrs := map[string]any{}
		if altEmail != "" && altEmail != email {
			attrs["alternative_email"] = altEmail
		}
		if dn := get(row, "display_name", "name", "full_name"); dn != "" {
			attrs["display_name"] = dn
		}
		if dept := get(row, "department"); dept != "" {
			attrs["department"] = dept
		}
		if title := get(row, "job_title", "title"); title != "" {
			attrs["job_title"] = title
		}
		if comp := get(row, "company_name", "company", "organization"); comp != "" {
			attrs["company_name"] = comp
		} else if opts.CompanyName != "" {
			attrs["company_name"] = opts.CompanyName
		}

		records = append(records, Record{
			ExternalID: extID,
			Username:   email,
			Email:      email,
			FirstName:  fn,
			LastName:   ln,
			Phone:      get(row, "phone", "mobile"),
			Status:     status,
			Attributes: attrs,
		})
	}
	return records, nil
}
