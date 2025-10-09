package risk

import (
    "regexp"
    "strings"
    "time"
)

type WhoisParsed struct {
    RegistrantCountry string
    RegistrantName    string
    CreationDate      *time.Time
    ExpiryDate        *time.Time
    Registrar         string
    Nameservers       []string
    StatusFlags       []string
    IsParked          bool
}

var (
    reRegistrar  = regexp.MustCompile(`(?i)^Registrar:\s*(.+)$`)
    reRegName    = regexp.MustCompile(`(?i)Registrant Name:\s*(.+)$`)
    reRegCountry = regexp.MustCompile(`(?i)Registrant Country:\s*(.+)$`)
    reCreate     = regexp.MustCompile(`(?i)Creation Date:\s*([0-9T:.\-Z+ ]+)`)
    reExpire     = regexp.MustCompile(`(?i)Registry Expiry Date:\s*([0-9T:.\-Z+ ]+)`)
    reNS         = regexp.MustCompile(`(?i)^Name Server:\s*([A-Za-z0-9\.\-]+)`)
    reStatus     = regexp.MustCompile(`(?i)^Domain Status:\s*([A-Za-z0-9\-]+)`)
    parkKeywords = []string{"sedoparking", "parkingcrew", "bodis", "dan.com", "afternic", "unitimedomains"}
)

func parseDate(s string) *time.Time {
    layouts := []string{time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02 15:04:05", "2006-01-02"}
    for _, l := range layouts {
        if t, err := time.Parse(l, strings.TrimSpace(s)); err == nil { return &t }
    }
    return nil
}

func ParseWhois(raw string) WhoisParsed {
    lines := strings.Split(raw, "\n")
    var p WhoisParsed
    ns := map[string]struct{}{}
    status := map[string]struct{}{}
    for _, line := range lines {
        line = strings.TrimSpace(line)
        if m := reRegistrar.FindStringSubmatch(line); len(m) == 2 { p.Registrar = strings.TrimSpace(m[1]); continue }
        if m := reRegName.FindStringSubmatch(line); len(m) == 2 { p.RegistrantName = strings.TrimSpace(m[1]); continue }
        if m := reRegCountry.FindStringSubmatch(line); len(m) == 2 { p.RegistrantCountry = strings.TrimSpace(m[1]); continue }
        if m := reCreate.FindStringSubmatch(line); len(m) == 2 && p.CreationDate == nil { p.CreationDate = parseDate(m[1]); continue }
        if m := reExpire.FindStringSubmatch(line); len(m) == 2 && p.ExpiryDate == nil { p.ExpiryDate = parseDate(m[1]); continue }
        if m := reNS.FindStringSubmatch(line); len(m) == 2 { ns[strings.ToLower(strings.TrimSpace(m[1]))] = struct{}{}; continue }
        if m := reStatus.FindStringSubmatch(line); len(m) == 2 { status[strings.ToLower(strings.TrimSpace(m[1]))] = struct{}{}; continue }
    }
    for k := range ns { p.Nameservers = append(p.Nameservers, k) }
    for k := range status { p.StatusFlags = append(p.StatusFlags, k) }
    all := strings.ToLower(raw)
    for _, kw := range parkKeywords { if strings.Contains(all, kw) { p.IsParked = true; break } }
    return p
}


