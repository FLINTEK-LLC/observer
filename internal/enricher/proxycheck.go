// Copyright (c) 2026 FLINTEK LLC
// Licensed under the Apache License, Version 2.0.
// See LICENSE in the project root for license information.

package enricher

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/flintek-llc/observer/internal/detect"
	"github.com/flintek-llc/observer/internal/model"
)

// ProxyCheckEnricher queries proxycheck.io's VPN/proxy/Tor/residential-proxy
// detection API. Spur.us was evaluated as the primary source for this kind of
// signal but its Community (free) tier is UI-only — the Context API that
// would feed Observer requires a paid Teams plan ($200/mo). proxycheck.io's
// free tier is the closest substitute: a real API key, VPN/proxy/Tor/residential
// classification, and risk scoring 0-100.
//
// Without a key: 100 free queries/day, shared across the whole proxycheck.io
// service (no attribution to this host specifically).
// With a free key (https://proxycheck.io/pricing/, "Free" plan): 1,000
// queries/day attributed to the account, same response fields as paid plans.
type ProxyCheckEnricher struct {
	apiKey  string
	baseURL string
	client  *http.Client
}

func NewProxyCheck(apiKey string) *ProxyCheckEnricher {
	return &ProxyCheckEnricher{
		apiKey:  apiKey,
		baseURL: "https://proxycheck.io/v2",
		client:  newHTTPClient(),
	}
}

func (p *ProxyCheckEnricher) Name() string { return "proxycheck" }

func (p *ProxyCheckEnricher) SupportedTypes() []detect.ObservableType {
	return []detect.ObservableType{detect.TypeIPv4, detect.TypeIPv6}
}

func (p *ProxyCheckEnricher) Enrich(ctx context.Context, observable string, oType detect.ObservableType) (*model.SourceResult, error) {
	if !supportsType(p.SupportedTypes(), oType) {
		return unsupportedResult(p.Name()), ErrUnsupportedType
	}

	params := url.Values{
		"vpn":  {"1"}, // enable VPN/proxy/residential-proxy detection
		"asn":  {"1"}, // include ASN/org info
		"risk": {"1"}, // include 0-100 risk score
		"seen": {"1"}, // include last-seen timestamp for the detection
	}
	if p.apiKey != "" {
		params.Set("key", p.apiKey)
	}

	endpoint := fmt.Sprintf("%s/%s?%s", p.baseURL, url.PathEscape(observable), params.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errResult(p.Name(), fmt.Sprintf("request error: %v", err)), nil
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return errResult(p.Name(), fmt.Sprintf("connection failed: %v", sanitizeErr(err, p.apiKey))), nil
	}
	defer resp.Body.Close()

	if sr := classifyStatus(p.Name(), resp.StatusCode); sr != nil {
		return sr, nil
	}

	// proxycheck.io returns 200 with a "status" field even for errors (e.g.
	// bad key, rate limit) — a raw map lets us pull the per-IP object out
	// without needing a second struct for every status value.
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return errResult(p.Name(), fmt.Sprintf("decode error: %v", err)), nil
	}

	var status string
	if s, ok := raw["status"]; ok {
		_ = json.Unmarshal(s, &status)
	}
	if status == "warning" || status == "error" || status == "denied" {
		var msg string
		if m, ok := raw["message"]; ok {
			_ = json.Unmarshal(m, &msg)
		}
		if msg == "" {
			msg = "status: " + status
		}
		if status == "denied" {
			// Denied almost always means the daily quota (100/day keyless,
			// 1000/day free-key) has been exhausted.
			return rateLimitedResult(p.Name()), nil
		}
		return errResult(p.Name(), msg), nil
	}

	ipData, ok := raw[observable]
	if !ok {
		return errResult(p.Name(), "no data returned for observable"), nil
	}

	var rec struct {
		ASN          string `json:"asn"`
		Provider     string `json:"provider"`
		Organisation string `json:"organisation"`
		Country      string `json:"country"`
		ISOCode      string `json:"isocode"`
		Proxy        string `json:"proxy"` // "yes" | "no"
		Type         string `json:"type"`  // "VPN", "Residential", "Business", "TOR", etc.
		Risk         *int   `json:"risk"`
		LastSeen     string `json:"last seen human"`
	}
	if err := json.Unmarshal(ipData, &rec); err != nil {
		return errResult(p.Name(), fmt.Sprintf("decode error: %v", err)), nil
	}

	data := map[string]any{
		"asn":          rec.ASN,
		"org":          firstNonEmpty(rec.Provider, rec.Organisation),
		"country":      rec.Country,
		"country_code": rec.ISOCode,
		"is_proxy":     rec.Proxy == "yes",
		"type":         rec.Type, // VPN / Residential / Business / TOR / Compromised / etc.
		"last_seen":    rec.LastSeen,
	}
	if rec.Risk != nil {
		data["risk_score"] = *rec.Risk
	}
	if p.apiKey == "" {
		data["note"] = "keyless query: shared 100/day quota, not attributed to this account"
	}

	return &model.SourceResult{
		Name:   p.Name(),
		Status: "ok",
		Data:   data,
		RawURL: fmt.Sprintf("https://proxycheck.io/v2/%s", observable),
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
