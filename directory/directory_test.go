package directory_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/trustportidentity/identity-go/directory"
)

func TestConnectorsCSVAndSafeImport(t *testing.T) {
	csvData := "email,alternative_email,display_name,department,job_title\n" +
		"ada@mgxresearch.com,ada.personal@gmail.com,=Ada Obi,Engineering,Lead Engineer\n"
	recs, err := directory.ParseSafeCSV(strings.NewReader(csvData), directory.CSVOptions{
		CompanyDomain: "mgxresearch.com",
		CompanyName:   "MGX",
	})
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(recs) != 1 || recs[0].FirstName != "Ada" || recs[0].Attributes["alternative_email"] != "ada.personal@gmail.com" {
		t.Fatalf("unexpected csv record: %+v", recs)
	}

	civeRecs := directory.FromCiveHubDirectory([]directory.CiveHubUser{{
		ID:               "u1",
		Email:            "emekaorjiani@mgxresearch.com",
		AlternativeEmail: "icrationscompany@gmail.com",
		DisplayName:      "Chukwuemeka Orjiani",
		Role:             "admin",
	}}, directory.NormalizeOptions{CompanyName: "MGX"})
	if len(civeRecs) != 1 || civeRecs[0].Attributes["alternative_email"] != "icrationscompany@gmail.com" {
		t.Fatalf("unexpected civehub record: %+v", civeRecs)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mode, _ := body["mode"].(string)
		_ = json.NewEncoder(w).Encode(directory.ImportResult{
			RunID:    "run-1",
			Applied:  mode == "apply",
			PlanHash: "hash-abc",
			Summary:  directory.Summary{Total: 1, Create: 1},
		})
	}))
	defer srv.Close()

	client, err := directory.NewClient(directory.ClientConfig{
		BaseURL:     srv.URL,
		BearerToken: "test_mock_scim_token",
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	res, err := client.PreviewAndApplySafe(context.Background(), civeRecs, directory.Rules{Source: "civehub-mgx"}, directory.ApplyGuardrails{})
	if err != nil || !res.Applied {
		t.Fatalf("preview and apply failed: res=%+v err=%v", res, err)
	}
}
