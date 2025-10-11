package whois

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

var apiKey string

func init() {

	err := godotenv.Load()
	if err != nil {
		// fmt.Println("Error loading .env file")
	}

	apiKey = os.Getenv("WHOIS_API_KEY")
}

type WhoisRecord struct {
	CreatedDate string `json:"createdDate"`
	DomainName  string `json:"domainName"`
}

type WhoisResponse struct {
	WhoisRecord WhoisRecord `json:"WhoisRecord"`
}

// CheckDomainAge attempts to parse the creation date using multiple formats.
func checkDomainAge(createdDate string) int {
	// Updated formats to include cases with `T` separator and timezone offsets
	formats := []string{
		time.RFC3339,
		"2006-01-02T15:04:05-0700",  // With T separator and offset
		"2006-01-02T15:04:05",       // Without timezone
		"2006-01-02 15:04:05 -0700", // Space separator with offset
		"2006-01-02",                // Date only
	}

	var t time.Time
	var err error

	// Try parsing with each format until successful
	for _, format := range formats {
		t, err = time.Parse(format, createdDate)
		if err == nil {
			break
		}
	}
	if err != nil {
		fmt.Println("Date parsing failed:", err)
		return 0
	}

	now := time.Now()
	daysSinceRegistration := int(now.Sub(t).Hours() / 24)

	return daysSinceRegistration
}

// WHOIS using local whois command
func GetDomainAgeRiskPoint(domain string) (int, error) {
	// Use local whois command instead of API
	cmd := exec.Command("whois", domain)
	output, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("whois command failed for domain: %s", domain)
	}

	// Parse the whois output to find creation date
	whoisText := string(output)
	createdDate := parseWhoisCreationDate(whoisText)
	if createdDate == "" {
		return 0, fmt.Errorf("whois record missing or incomplete for domain: %s", domain)
	}

	// Check domain age
	days := checkDomainAge(createdDate)
	fmt.Printf("Domain '%s' registration date: %s (registered %d days ago).\n", domain, createdDate, days)

	if days < 30 {
		return 5, nil
	}
	return 0, nil
}

// Parse creation date from whois text output
func parseWhoisCreationDate(whoisText string) string {
	lines := strings.Split(whoisText, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Look for various creation date patterns
		if strings.HasPrefix(strings.ToLower(line), "creation date:") ||
		   strings.HasPrefix(strings.ToLower(line), "created on:") ||
		   strings.HasPrefix(strings.ToLower(line), "created:") {
			// Extract the date part - handle multiple colons in the date
			lowerLine := strings.ToLower(line)
			if strings.Contains(lowerLine, "creation date:") {
				idx := strings.Index(lowerLine, "creation date:")
				return strings.TrimSpace(line[idx+len("creation date:"):])
			} else if strings.Contains(lowerLine, "created on:") {
				idx := strings.Index(lowerLine, "created on:")
				return strings.TrimSpace(line[idx+len("created on:"):])
			} else if strings.Contains(lowerLine, "created:") {
				idx := strings.Index(lowerLine, "created:")
				return strings.TrimSpace(line[idx+len("created:"):])
			}
		}
	}
	return ""
}
