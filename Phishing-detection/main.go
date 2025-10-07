package main

import (
    "flag"
    "fmt"
    "net"
    "net/url"
    "os"
    backendclient "phishingTool/backend/client"
    "phishingTool/fishAnimation"
    "phishingTool/possiblePhishing"
    "phishingTool/FortiCoreAnimation"
    "regexp"
    "strings"

    "github.com/joho/godotenv"
)

func obfuscateDots(s string) string {
    return strings.ReplaceAll(s, ".", "[.]")
}

func riskLabel(score float64) string {
    if score >= 0.6 {
        return "Critical"
    }
    if score >= 0.25 {
        return "High"
    }
    if score <= 0.0001 {
        return "No Threat Detected"
    }else {
        return "Low"
    }
     
}

func buildReason(details map[string]interface{}) string {
    if details == nil {
        return ""
    }
    reasons := []string{}
    if v, ok := details["shortener_expanded"].(bool); ok && v {
        reasons = append(reasons, "Shortener expanded to final URL")
    }
    if v, ok := details["long_path_or_query"].(bool); ok && v {
        reasons = append(reasons, "Long path/query detected")
    }
    if v, ok := details["punycode_or_unicode"].(bool); ok && v {
        reasons = append(reasons, "Punycode/IDN host detected")
    }
    if hits, ok := details["keyword_hits"].([]interface{}); ok && len(hits) > 0 {
        parts := []string{}
        for _, h := range hits {
            if s, ok := h.(string); ok { parts = append(parts, s) }
        }
        if len(parts) > 0 {
            reasons = append(reasons, "Keywords: "+strings.Join(parts, ", "))
        }
    }
    if v, ok := details["jwt_like_param"].(bool); ok && v {
        reasons = append(reasons, "JWT-like token in query")
    }
    return strings.Join(reasons, "; ")
}

func riskEvaluate(urlStr string, whoisRiskProvider func(domain string) (int, error)) string {
	parsedURL, err := url.Parse(urlStr)
	if err != nil {
		return "Invalid URL"
	}

	riskPoint := 0

	if parsedURL.Scheme != "https" {
		riskPoint += 2
		fmt.Println("Risk: HTTPS not used")
	}

	if len(parsedURL.String()) > 50 {
		riskPoint += 2
		fmt.Println("Risk: URL is too long")
	}

	shorteners := []string{"bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "buff.ly",
		"ow.ly", "shorte.st", "adf.ly", "cli.re", "bl.ink", "v.gd", "qr.ae", "post.ly", "u.to",
		"short.ie", "wp.me", "snipr.com", "po.st", "fic.kr", "tweez.me", "lnkd.in", "v.gd"}
	for _, shortener := range shorteners {
		if strings.Contains(parsedURL.Host, shortener) {
			riskPoint += 3
			fmt.Println("Risk: Shortened URL detected")
			break
		}
	}

	phishingKeys := []string{"secure", "login", "account", "signin", "update", "verify", "password", "aws",
		"payment", "paypal", "confirm", "webscr", "restrict", "unusual", "activity", "suspend", "bank", "microsoft", "cloud"}
	for _, keyword := range phishingKeys {
		if strings.Contains(urlStr, keyword) {
			riskPoint += 2
			fmt.Println("Risk: Potential phishing keyword detected")
			break
		}
	}

	suspiciousExtensions := []string{".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".pw", ".top", ".club",
		".info", ".cc", ".ws", ".buzz", ".space", ".review", ".biz", ".trade", ".bid", ".loan", ".date", ".faith",
		".racing", ".freenom", ".partners", ".ventures", ".cheap", ".guru", ".domains", ".plumbing"}
	for _, ext := range suspiciousExtensions {
		if strings.HasSuffix(parsedURL.Host, ext) {
			riskPoint += 3
			fmt.Println("Risk: Suspicious domain extension detected")
			break
		}
	}

	host := parsedURL.Hostname()
	if net.ParseIP(host) != nil {
		riskPoint += 3
		fmt.Println("Risk: IP address detected in URL")
	}

	subdomains := strings.Split(parsedURL.Host, ".")
	if len(subdomains) > 3 {
		riskPoint += 2
		fmt.Println("Risk: Excessive subdomains detected")
	}

	suspiciousCharPattern := `[@!%&\^\*\(\)\{\}\[\]\\:;\"\'<>,\?\/~]`
	if matched, _ := regexp.MatchString(suspiciousCharPattern, urlStr); matched {
		riskPoint += 2
		fmt.Println("Risk: Suspicious characters detected")
	}

    ageRisk, err := whoisRiskProvider(parsedURL.Hostname())
	if err != nil {
		fmt.Println("Error during domain age check", err)
	} else {
		riskPoint += ageRisk
	}

	if riskPoint >= 7 {
		return "Potential phishing site (Risk Point: " + fmt.Sprint(riskPoint) + ")"
	}
	return "Not a phishing site (Risk Point: " + fmt.Sprint(riskPoint) + ")"
}

func cleanURL(url string) string {
	url = strings.TrimPrefix(url, "http://")
	url = strings.TrimPrefix(url, "https://")
	url = strings.TrimPrefix(url, "www.")
	return url
}

func main() {

	err := godotenv.Load()
	if err != nil {
		// fmt.Println("Error loading .env file")
	}

    _ = os.Getenv("SERVICE_TOKEN")

	FortiCoreAnimation.PrintAnimation()
	fishAnimation.AnimateFish()
	urlPtr := flag.String("u", "", "URL to check")
	suspectUrls := flag.Bool("s", false, "Check for possible phishings, suspect URLs")
	flag.Parse()

	if *urlPtr == "" {
		fmt.Println("\nPlease enter a valid URL")
		return
	}

    // Normalize raw input: if no scheme but includes path/query, prefix https:// for parsing
    rawInput := *urlPtr
    if !strings.HasPrefix(rawInput, "http://") && !strings.HasPrefix(rawInput, "https://") {
        if strings.Contains(rawInput, "/") || strings.Contains(rawInput, "?") {
            rawInput = "https://" + rawInput
        }
    }
    cleanedURL := cleanURL(rawInput)
    fmt.Println("Checking URL:", obfuscateDots(cleanedURL))

    if *suspectUrls {
		possiblePhishing.CheckPhishing(cleanedURL)
		fmt.Println("Check suspect URLs in suspectUrls.txt")
	}

    // Use backend client with single service token
    client := backendclient.New()

    ipqsRes, err := client.IPQS(cleanedURL)
    if err != nil {
        fmt.Println("Error during IPQualityScore check via backend:", err)
        return
    }
    // interpret IPQS result
    if val, ok := ipqsRes["phishing"]; ok {
        if b, isBool := val.(bool); isBool && b {
            fmt.Println("URL found as phishing in IPQualityScore")
            return
        } else if isBool && !b {
            fmt.Println("URL not found in IPQualityScore")
        }
    }

    usomFound, usomModels, err := client.USOM(cleanedURL)
    if err != nil {
        fmt.Println("USOM check error via backend:", err)
    } else if usomFound {
        fmt.Printf("URL found as phishing in USOM: %v\n", usomModels)
        return
    } else {
        fmt.Println("URL not found in USOM")
    }

    gsStatus, err := client.GoogleSB(cleanedURL)
    if err != nil {
        fmt.Println("Google Safe Browsing error via backend:", err)
    } else if gsStatus == 1 {
        fmt.Println("URL found as phishing in Google Safe Browsing")
    } else if gsStatus == -1 {
        fmt.Println("URL not found in Google Safe Browsing")
    } else {
        fmt.Println("Google Safe Browsing result uncertain")
    }

    vtResult, err := client.VirusTotal(cleanedURL)
    if err != nil {
        fmt.Println("VirusTotal error via backend:", err)
    } else if vtResult == 1 {
        fmt.Println("URL found as phishing in VirusTotal")
        return
    } else if vtResult == -1 {
        fmt.Println("URL not found in VirusTotal")
    }

    abuseStatus, err := client.AbuseIP(cleanedURL)
    if err != nil {
        fmt.Println("AbuseIP error via backend:", err)
    } else if abuseStatus == 1 {
        fmt.Println("URL found as phishing in AbuseIP")
        return
    } else if abuseStatus == -1 {
        fmt.Println("URL found safe in AbuseIP")
    } else {
        fmt.Println("URL not found in AbuseIP")
    }

    // Build final URL with scheme for analysis
    var fullURL string
    if strings.HasPrefix(rawInput, "https://") {
        fullURL = "https://" + cleanedURL
    } else if strings.HasPrefix(rawInput, "http://") {
        fullURL = "http://" + cleanedURL
    } else {
        fullURL = "https://" + cleanedURL
    }

    // Prefer backend analysis for balanced scoring; fallback to local heuristic on error
    if analysis, err := client.Analyze(fullURL); err == nil {
        lbl := riskLabel(analysis.RiskScore)
        fmt.Printf("Risk Score: %.2f, Confidence: %.2f\n", analysis.RiskScore, analysis.Confidence)
        fmt.Println("Level:", lbl)
        reason := buildReason(analysis.Details)
        if reason != "" { fmt.Println("Reason:", reason) }
        if rd, ok := analysis.Details["registered_domain"]; ok {
            if s, ok := rd.(string); ok {
                fmt.Println("Domain:", obfuscateDots(s))
            }
        }
        return
    }

    result := riskEvaluate(fullURL, func(domain string) (int, error) { return client.Whois(domain) })
    fmt.Println("Sonuç:", result)
}
