package backend

import (
	"context"
	"math"
	"net"
	"regexp"
	"strings"
	"time"

	"phishingTool/backend/netx"
	"phishingTool/backend/risk"
	"phishingTool/whois"
)

type AnalysisRequest struct {
	URL string `json:"url"`
}

type AnalysisResult struct {
	RiskScore  float64            `json:"risk_score"`
	Confidence float64            `json:"confidence"`
	Details    map[string]any     `json:"details"`
	Chain      []string           `json:"redirect_chain"`
	FinalURL   string             `json:"final_url"`
}

// Helper for server timing measurement
func measureExecutionTime(start time.Time) float64 {
	return time.Since(start).Seconds()
}

func (s *server) analyzeURL(raw string, cfg Config) (AnalysisResult, error) {
	start := time.Now()
	details := map[string]any{}

	norm, err := NormalizeURL(raw)
	if err != nil {
		return AnalysisResult{}, err
	}

	details["normalized"] = norm.URL.String()
	details["registered_domain"] = norm.RegisteredDomain
	details["analysis_started_at"] = time.Now().Format(time.RFC3339)

	// Track initial scheme
	initialHTTP := strings.EqualFold(norm.URL.Scheme, "http")
	if initialHTTP {
		details["initial_scheme_http"] = true
	}

	// Check for IP-based domains (no real hostname)
	if ip := net.ParseIP(norm.URL.Hostname()); ip != nil {
		details["ip_address_url"] = true
		details["ip_address_type"] = "ipv4"
		if ip.To4() == nil {
			details["ip_address_type"] = "ipv6"
		}
	}

	// Shortener expansion (configurable)
	if _, isShort := cfg.Shorteners[strings.ToLower(norm.URL.Hostname())]; isShort {
		details["shortener_detected"] = true
		if cfg.ExpandShorteners {
			final, chain, err := ResolveRedirects(norm.URL.String(), cfg.MaxRedirect)
			if err == nil {
				details["shortener_expanded"] = true
				details["redirect_chain"] = chain
				details["final_url"] = final
				norm, _ = NormalizeURL(final)
			} else {
				details["shortener_expand_error"] = errString(err)
			}
		}
	}

	// DNS pre-check with fallback resolvers (log only)
	if _, err := netx.ResolveWithFallback(norm.URL.Hostname(), []string{"8.8.8.8","1.1.1.1","9.9.9.9"}); err != nil {
		details["dns_error"] = errString(err)
	}

	// Redirect resolution for general case
	final, chain, _ := ResolveRedirects(norm.URL.String(), cfg.MaxRedirect)
	details["redirect_chain"] = chain
	details["final_url"] = final
	finalNorm, _ := NormalizeURL(final)

	// Extract base domain (eTLD+1) for subdomain verification
	baseDomain := netx.BaseDomain(finalNorm.URL.Hostname())
	details["base_domain"] = baseDomain
	details["debug_early_base_domain"] = baseDomain

	// TLS validation
	var tlsScore float64
	var tlsValid bool
	if finalNorm.URL.Scheme == "https" {
		valid, tlsInfo, err := CheckTLS(finalNorm.URL)
		details["tls_info"] = tlsInfo
		details["tls_error"] = errString(err)
		tlsValid = valid && err == nil
	} else {
		details["insecure_http"] = true
	}

	details["tls_valid"] = tlsValid
	if tlsValid {
		tlsScore = 1.0
	} else if finalNorm.URL.Scheme == "https" {
		tlsScore = 0.2
	} else {
		tlsScore = 0.0
	}

	// Character heuristics (punycode/non-ascii)
	charScore := 1.0
	host := finalNorm.URL.Hostname()
	details["debug_early_host"] = host
	if IsPunycode(host) || !isASCII(host) {
		charScore = 0.1
		details["punycode_or_unicode"] = true
	}

	// Typosquat against a small brand set
	brands := []string{"microsoft","google","paypal","apple","facebook","amazon"}
	maxTyposcore := 0
	for _, b := range brands {
		r := risk.IsTyposquat(b, host)
		if r.Score > maxTyposcore {
			maxTyposcore = r.Score
			details["brand_lookalike"] = map[string]any{"brand": b, "score": r.Score, "reasons": r.Reasons}
		}
	}
	if maxTyposcore >= 60 {
		charScore = math.Min(charScore, 0.3)
	}

	// Subdomain verification logic: WHOIS root domain first, then subfinder
	subdomainVerified := false
	subdomainUnverified := false
	details["debug_host"] = host
	details["debug_base_domain"] = baseDomain
	details["debug_is_subdomain"] = host != baseDomain
	
	if host != baseDomain {
		// Step 1: WHOIS the root domain first
		_, whoisErr := whois.GetDomainAgeRiskPoint(baseDomain)
		if whoisErr != nil {
			// WHOIS failed for root domain -> Critical
			details["whois_root_domain_failed"] = true
			details["whois_error"] = errString(whoisErr)
			details["critical_due_to_whois_root_failure"] = true
		} else {
			// Step 2: WHOIS succeeded, now check subdomain with subfinder
			
			details["whois_succeeded"] = true
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			subs, err := netx.EnumerateSubdomains(ctx, baseDomain)
			cancel()
			if err == nil {
				details["subdomain_count"] = len(subs)
				details["target_host"] = host
				details["base_domain"] = baseDomain
				details["subfinder_succeeded"] = true
				if _, ok := subs[host]; ok {
					// Subdomain found in subfinder -> Safe
					details["subdomain_verified"] = true
					subdomainVerified = true
				} else {
					// Subdomain NOT found in subfinder -> Critical
					details["subdomain_unverified"] = true
					subdomainUnverified = true
					details["critical_due_to_subdomain_not_found"] = true
				}
			} else {
				// Subfinder failed -> Critical
				details["subfinder_error"] = errString(err)
				details["critical_due_to_subfinder_failure"] = true
				details["subfinder_succeeded"] = false
			}
		}
	}

    // Detect multiple subdomain levels
	subParts := strings.Split(host, ".")
	if len(subParts) > 3 {
		details["deep_subdomain"] = true
	}

	// Content sanity
	contentScore := 1.0
	if finalNorm.URL.Scheme == "http" {
		contentScore *= 0.8
		details["http_penalty"] = true
	}

	if len(finalNorm.Path) > 150 || len(finalNorm.URL.RawQuery) > 300 {
		contentScore = 0.6
		details["long_path_or_query"] = true
	}

	// Suspicious keywords
	lower := strings.ToLower(finalNorm.Path + "?" + finalNorm.URL.RawQuery)
	keywords := []string{"login", "verify", "update", "password", "secure", "account", "confirm"}
	hitKeywords := []string{}
	for _, k := range keywords {
		if strings.Contains(lower, k) {
			contentScore *= 0.85
			hitKeywords = append(hitKeywords, k)
		}
	}
	if len(hitKeywords) > 0 {
		details["keyword_hits"] = hitKeywords
	}

	// Detect base64 encoded data in query
	base64Like := regexp.MustCompile(`(?i)[A-Za-z0-9+/=]{20,}`)
	if base64Like.MatchString(finalNorm.URL.RawQuery) {
		contentScore *= 0.8
		details["base64_like_param"] = true
	}

	// Detect JWT-like tokens
	jwtLike := regexp.MustCompile(`(?i)[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	if jwtLike.MatchString(finalNorm.URL.RawQuery) {
		contentScore *= 0.8
		details["jwt_like_param"] = true
	}

	// Domain reputation placeholder
	repScore := 1.0

	// Allowlist
	allowlistedBase := false
	if _, ok := cfg.Allowlist[strings.ToLower(finalNorm.RegisteredDomain)]; ok {
		allowlistedBase = true
		details["allowlisted"] = true
		if tlsValid && finalNorm.URL.Scheme == "https" {
			repScore = math.Max(repScore, 0.9)
			contentScore = math.Max(contentScore, 0.9)
		} else {
			details["allowlist_ignored_due_to_insecure"] = true
		}
	}

	// If base domain is allowlisted with valid TLS, relax content heuristics and ignore WHOIS-critical
	if allowlistedBase && tlsValid {
		// mark for reasons
		details["allowlist_content_relaxed"] = true
	}

	// Weighted combination (existing logic)
	w := cfg.Weights
	good := w.DomainReputation*repScore + w.RedirectSanity*1.0 + w.TLS*tlsScore + w.ContentSanity*contentScore + w.CharacterHeur*charScore
	overallRisk := 1 - good
	if overallRisk < 0 {
		overallRisk = 0
	}
	if overallRisk > 1 {
		overallRisk = 1
	}

	confidence := 0.6  
	if tlsValid { confidence += 0.1 }
	if charScore != 1.0 { confidence += 0.1 }

	// HTTP on allowlisted domain override
	if v, ok := details["allowlisted"].(bool); ok && v {
		if initialHTTP {
			details["critical_due_to_http_on_allowlisted"] = true
			overallRisk = 0.95
			confidence = 0.9 
		}
	}

	// Subdomain verification policy - clear logic flow
	if host != baseDomain {
		// Check for allowlisted subdomain first (most lenient)
		if allowlistedBase && tlsValid && details["whois_succeeded"] == true {
			// Subdomain of allowlisted domain with valid HTTPS and WHOIS -> Very Safe
			overallRisk = 0.02
			confidence = 0.95
			details["subdomain_policy"] = "allowlisted_subdomain_safe"
		} else if subdomainVerified {
			// Subdomain verified by subfinder -> Very Safe
			overallRisk = 0.02
			confidence = 0.95 
			details["subdomain_policy"] = "verified_safe"
		} else if details["critical_due_to_whois_root_failure"] == true {
			// WHOIS root domain failed -> Critical
			overallRisk = 0.95
			confidence = 0.9 
		} else if details["critical_due_to_subfinder_failure"] == true {
			// Subfinder failed -> Critical
			overallRisk = 0.95
			confidence = 0.9 
		} else if details["critical_due_to_subdomain_not_found"] == true || subdomainUnverified {
			// Subdomain not found in subfinder -> Critical (only if not allowlisted)
			overallRisk = 0.95
			confidence = 0.9 
		}
	}

	details["analysis_duration_seconds"] = measureExecutionTime(start)
	// Policy decision (suggested actions)
	decision := risk.PolicyEngine(int(overallRisk*100), false)
	details["policy_decision"] = decision

	return AnalysisResult{
		RiskScore:  overallRisk,
		Confidence: math.Min(confidence, 0.95 ),
		Details:    details,
		Chain:      chain,
		FinalURL:   finalNorm.URL.String(),
	}, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

func errString(err error) string {
	if err == nil { return "" }
	return err.Error()
}

// detectBrandLookalike applies a simple ASCII confusables mapping and
// checks if the normalized host resembles a known brand (e.g., microsoft).
func detectBrandLookalike(host string) (string, bool) {
	// Only evaluate the registered label section to avoid TLD noise
	h := strings.ToLower(host)
	// Confusable replacements
	// rn->m, vv->w, l->1 (skip), 0->o, 1->i (approx), 5->s etc.
	replacements := []struct{ old, new string }{
		{"rn", "m"},
		{"vv", "w"},
		{"0", "o"},
		{"1", "l"},
		{"3", "e"},
		{"5", "s"},
		{"$", "s"},
		{"@", "a"},
	}
	skeleton := h
	for _, r := range replacements {
		skeleton = strings.ReplaceAll(skeleton, r.old, r.new)
	}
	brands := []string{"microsoft", "google", "paypal", "apple", "facebook", "amazon"}
	for _, b := range brands {
		if strings.Contains(skeleton, b) && !strings.Contains(h, b) {
			return b, true
		}
	}
	return "", false
}
