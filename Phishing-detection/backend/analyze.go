package backend

import (
    "math"
    "regexp"
    "strings"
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

func (s *server) analyzeURL(raw string, cfg Config) (AnalysisResult, error) {
    details := map[string]any{}

    norm, err := NormalizeURL(raw)
    if err != nil {
        return AnalysisResult{}, err
    }
    details["normalized"] = norm.URL.String()
    details["registered_domain"] = norm.RegisteredDomain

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

    // Redirect resolution for general case
	final, chain, _ := ResolveRedirects(norm.URL.String(), cfg.MaxRedirect)
    details["redirect_chain"] = chain
    details["final_url"] = final
    finalNorm, _ := NormalizeURL(final)

    // TLS check
    var tlsScore float64
    var tlsValid bool
	if finalNorm.URL.Scheme == "https" {
        valid, tlsInfo, err := CheckTLS(finalNorm.URL)
        details["tls_info"] = tlsInfo
        details["tls_error"] = errString(err)
        tlsValid = valid && err == nil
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
    if IsPunycode(host) || !isASCII(host) {
        charScore = 0.1
        details["punycode_or_unicode"] = true
    }

    // Content sanity
    contentScore := 1.0
    if len(finalNorm.Path) > 150 || len(finalNorm.URL.RawQuery) > 300 {
        contentScore = 0.6
        details["long_path_or_query"] = true
    }
    // suspicious keywords in path/query only
    lower := strings.ToLower(finalNorm.Path + "?" + finalNorm.URL.RawQuery)
    keywords := []string{"login", "verify", "update", "password", "secure", "account", "confirm"}
    hitKeywords := []string{}
    for _, k := range keywords {
        if strings.Contains(lower, k) {
            contentScore *= 0.85
            hitKeywords = append(hitKeywords, k)
        }
    }
    if len(hitKeywords) > 0 { details["keyword_hits"] = hitKeywords }
    // Detect JWT-like long tokens in query values
    // Rough regex: header.payload.signature with base64url chars
    jwtLike := regexp.MustCompile(`(?i)[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
    if jwtLike.MatchString(finalNorm.URL.RawQuery) {
        contentScore *= 0.8
        details["jwt_like_param"] = true
    }

    // Domain reputation: use existing backends (heuristic: map statuses to [0,1])
    // We invoke internal functions to avoid API keys leak: the handlers rely on env.
    repScore := 1.0
    {
        // Prefer good signals from multiple sources
        // We won't call here to external APIs to avoid duplication; this is a placeholder hook
        // The actual endpoint will delegate to existing handlers in the HTTP layer
    }

	// Allowlist influence
	if _, ok := cfg.Allowlist[strings.ToLower(finalNorm.RegisteredDomain)]; ok {
		details["allowlisted"] = true
        repScore = math.Max(repScore, 0.9)
        contentScore = math.Max(contentScore, 0.9)
    }

    // Weighted combine
    w := cfg.Weights
    // Interpret component scores as [0(good)..1(good)] then translate to risk
    good := w.DomainReputation*repScore + w.RedirectSanity*1.0 + w.TLS*tlsScore + w.ContentSanity*contentScore + w.CharacterHeur*charScore
    overallRisk := 1 - good
    if overallRisk < 0 {
        overallRisk = 0
    }
    if overallRisk > 1 {
        overallRisk = 1
    }

    // Confidence: more signals -> higher confidence
    confidence := 0.6
    if tlsValid { confidence += 0.1 }
    if charScore != 1.0 { confidence += 0.1 }

    return AnalysisResult{
        RiskScore:  overallRisk,
        Confidence: math.Min(confidence, 0.95),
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


