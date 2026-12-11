package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"

	"github.com/umutguvenxyz/gong/internal/model"
)

// SARIF 2.1.0 ciktisi (GitHub code scanning, GitLab, Azure DevOps, IDE eklentileri).
//
// Endpoint / websocket bulgulari ALINMAZ: bunlar zafiyet degil kesif verisidir ve binlerce
// "uyari" uretir. Gurultu etiketli bulgular da alinmaz. Seviye: high -> error,
// medium -> warning, digerleri -> note. partialFingerprints ayni bulgunun taramalar arasinda
// tek uyari olarak izlenmesini saglar.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ShortDescription sarifText    `json:"shortDescription"`
	DefaultConfig    sarifDefault `json:"defaultConfiguration"`
}

type sarifDefault struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	Physical sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	Artifact sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

// sarifMaxLocations bulgu basina en fazla konum (ayni satici JS'i yuzlerce sayfada).
const sarifMaxLocations = 10

var kindTitle = map[model.Kind]string{
	model.KindSecret:    "Secret / token",
	model.KindSensitive: "Hassas dosya referansi",
	model.KindCloud:     "Bulut servisi",
	model.KindGraphQL:   "GraphQL operasyonu",
	model.KindSourceMap: "Source map",
}

func sarifLevel(l model.Level) string {
	switch l {
	case model.LevelHigh:
		return "error"
	case model.LevelMedium:
		return "warning"
	}
	return "note"
}

// WriteSARIF JSON bulgularindan SARIF belgesi yazar.
func WriteSARIF(w io.Writer, version string, findings []JSONFinding) error {
	rules := map[string]sarifRule{}
	results := []sarifResult{}
	for _, f := range findings {
		title, ok := kindTitle[f.Type]
		if !ok || f.Noise != "" {
			continue
		}
		id := "gong/" + string(f.Type) + "/" + f.Category
		lvl := sarifLevel(f.Level)
		if r, ok := rules[id]; !ok || rank(lvl) < rank(r.DefaultConfig.Level) {
			rules[id] = sarifRule{ID: id, Name: title, ShortDescription: sarifText{title + ": " + f.Category},
				DefaultConfig: sarifDefault{lvl}}
		}
		sum := sha256.Sum256([]byte(DiffKey(f.Type, f.Category, f.Value)))
		res := sarifResult{
			RuleID: id, Level: lvl,
			Message:             sarifText{title + " [" + f.Category + "]: " + f.Value},
			PartialFingerprints: map[string]string{"gongFinding/v1": hex.EncodeToString(sum[:16])},
			Properties:          map[string]any{"domain": f.Domain},
		}
		if f.New {
			res.Properties["new"] = true
		}
		if f.Verify != nil {
			res.Properties["verify"] = f.Verify.Status
		}
		seen := map[string]bool{}
		for _, s := range f.Sources {
			u := s.URL
			if s.MapSource != "" {
				u += model.MapSep + s.MapSource
			}
			if seen[u] {
				continue
			}
			seen[u] = true
			if len(res.Locations) == sarifMaxLocations {
				res.Properties["more_locations"] = len(f.Sources) - sarifMaxLocations
				break
			}
			res.Locations = append(res.Locations, sarifLocation{sarifPhysical{sarifArtifact{u}}})
		}
		results = append(results, res)
	}
	var rl []sarifRule
	for _, r := range rules {
		rl = append(rl, r)
	}
	sort.Slice(rl, func(i, j int) bool { return rl[i].ID < rl[j].ID })
	if rl == nil {
		rl = []sarifRule{}
	}
	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{Name: "gong", Version: version,
				InformationURI: "https://github.com/umutguvenxyz/gong", Rules: rl}},
			Results: results,
		}},
	}
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(doc)
}

func rank(level string) int {
	switch level {
	case "error":
		return 0
	case "warning":
		return 1
	}
	return 2
}
