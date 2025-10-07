package backend

import (
    "os"
    "strconv"
    "strings"
)

type Weights struct {
    DomainReputation float64
    RedirectSanity   float64
    TLS              float64
    ContentSanity    float64
    CharacterHeur    float64
}

type Config struct {
    Weights     Weights
    Allowlist   map[string]struct{}
    Shorteners  map[string]struct{}
    MaxRedirect int
    ExpandShorteners bool
}

func getenvFloat(key string, def float64) float64 {
    s := os.Getenv(key)
    if s == "" {
        return def
    }
    v, err := strconv.ParseFloat(s, 64)
    if err != nil {
        return def
    }
    return v
}

func parseList(s string) map[string]struct{} {
    m := make(map[string]struct{})
    for _, item := range strings.Split(s, ",") {
        item = strings.TrimSpace(strings.ToLower(item))
        if item != "" {
            m[item] = struct{}{}
        }
    }
    return m
}

func loadDefaultAllowlist() map[string]struct{} {
    defaults := []string{
        "youtube.com", "youtu.be", "google.com", "github.com", "amazonaws.com",
    }
    m := make(map[string]struct{}, len(defaults))
    for _, d := range defaults {
        m[d] = struct{}{}
    }
    return m
}

func loadDefaultShorteners() map[string]struct{} {
    list := []string{"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly"}
    m := make(map[string]struct{}, len(list))
    for _, d := range list {
        m[d] = struct{}{}
    }
    return m
}

func LoadConfig() Config {
    maxRedirect := 5
    if v := os.Getenv("MAX_REDIRECTS"); v != "" {
        if n, err := strconv.Atoi(v); err == nil && n > 0 {
            maxRedirect = n
        }
    }
    allow := loadDefaultAllowlist()
    if v := os.Getenv("ALLOWLIST"); v != "" {
        allow = parseList(v)
    }
    short := loadDefaultShorteners()
    if v := os.Getenv("SHORTENERS"); v != "" {
        short = parseList(v)
    }
    expand := true
    if v := strings.ToLower(os.Getenv("EXPAND_SHORTENERS")); v != "" {
        expand = v == "1" || v == "true" || v == "yes"
    }
    return Config{
        Weights: Weights{
            DomainReputation: getenvFloat("W_DOMAIN", 0.50),
            RedirectSanity:   getenvFloat("W_REDIRECT", 0.20),
            TLS:              getenvFloat("W_TLS", 0.10),
            ContentSanity:    getenvFloat("W_CONTENT", 0.10),
            CharacterHeur:    getenvFloat("W_CHAR", 0.10),
        },
        Allowlist:   allow,
        Shorteners:  short,
        MaxRedirect: maxRedirect,
        ExpandShorteners: expand,
    }
}


