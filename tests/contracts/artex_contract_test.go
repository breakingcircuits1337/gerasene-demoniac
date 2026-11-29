// This test is copied into the pinned ARTEX-DEFENSE server package by
// the opt-in contract workflow. It does not start a server or database.
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/defense"
)

func TestGeraseneGenericContract(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("GD_CONTRACT_BATCH"))
	if err != nil {
		t.Fatal(err)
	}
	events, company, err := decodeDefenseBatchWithScope(bytes.NewReader(raw), time.Now())
	if err != nil || company != 0 || len(events) < 4 {
		t.Fatalf("unexpected batch normalization: count=%d company=%d err=%v", len(events), company, err)
	}
	var batch struct {
		Source string `json:"source"`
		Events []struct {
			ID string `json:"event_id"`
			Timestamp string `json:"timestamp"`
			Signature string `json:"signature"`
			Severity int `json:"severity"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &batch); err != nil {
		t.Fatal(err)
	}
	for i, e := range events {
		expected := batch.Events[i]
		stamp, err := time.Parse(time.RFC3339, expected.Timestamp)
		if err != nil || e.Source != "generic" || e.ExternalID != expected.ID ||
			e.Kind != "other" || e.Outcome != "unknown" ||
			e.Action != "gd_model_security_observation" || e.Signature != expected.Signature ||
			e.Severity != expected.Severity || !e.ObservedAt.Equal(stamp) ||
			!strings.HasPrefix(e.Signature, "gd.v1|") || e.SrcIP != "" || e.DstIP != "" ||
			e.Host != "" || e.Username != "" || e.VendorAlert || e.CuratedRuleID != "" {
			t.Fatalf("projection mismatch at event %d", i)
		}
		hits, err := defense.EvaluateEventWithSigma(e)
		if err != nil || len(hits) != 0 {
			t.Fatalf("unexpected detector result at %d: hits=%d err=%v", i, len(hits), err)
		}
	}
}
