package backend

import (
    "encoding/json"
    "path/filepath"
    "log"
    "net/http"
    "os"
    "strings"
    "sync"
    "time"

    IPQualityScore "phishingTool/IPQS"
    abuseIp "phishingTool/abuseIP"
    "phishingTool/googleSB"
    "phishingTool/usom"
    "phishingTool/virustotal"
    "phishingTool/whois"

    "github.com/joho/godotenv"
)

type server struct {
    serviceToken string
    apiKeys      map[string]struct{}
    limiter      *rateLimiter
}

type urlRequest struct {
    URL string `json:"url"`
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(status)
    _ = json.NewEncoder(w).Encode(payload)
}

// auth accepts either Authorization: Bearer <SERVICE_TOKEN> or X-Api-Key: <key>
func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        // Preflight
        if r.Method == http.MethodOptions {
            w.WriteHeader(http.StatusNoContent)
            return
        }

        // Accept Bearer token for admin/internal compatibility
        authHeader := r.Header.Get("Authorization")
        expected := "Bearer " + s.serviceToken
        if s.serviceToken != "" && authHeader == expected {
            next.ServeHTTP(w, r)
            return
        }
        // Check API key
        apiKey := r.Header.Get("X-Api-Key")
        if apiKey != "" {
            if _, ok := s.apiKeys[apiKey]; ok {
                next.ServeHTTP(w, r)
                return
            }
        }
        writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
    }
}

// Health check
func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
    writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// IPQS endpoint
func (s *server) handleIPQS(w http.ResponseWriter, r *http.Request) {
    var req urlRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
        return
    }
    client := IPQualityScore.NewIPQSClient()
    res, err := client.MaliciousURLScannerAPI(req.URL, map[string]string{})
    if err != nil {
        writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
        return
    }
    writeJSON(w, http.StatusOK, res)
}

// USOM endpoint
func (s *server) handleUSOM(w http.ResponseWriter, r *http.Request) {
    var req urlRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
        return
    }
    found, models := usom.CheckPhishing(req.URL)
    writeJSON(w, http.StatusOK, map[string]interface{}{
        "found":  found,
        "models": models,
    })
}

// Google Safe Browsing endpoint
func (s *server) handleGoogleSB(w http.ResponseWriter, r *http.Request) {
    var req urlRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
        return
    }
    status, _ := googleSB.CheckPhishingGoogleSB(req.URL)
    writeJSON(w, http.StatusOK, map[string]int{"status": status})
}

// VirusTotal endpoint
func (s *server) handleVirusTotal(w http.ResponseWriter, r *http.Request) {
    var req urlRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
        return
    }
    apiKey := os.Getenv("VIRUSTOTAL_API_KEY")
    status := virustotal.CheckPhishingVirusTotal(apiKey, req.URL)
    writeJSON(w, http.StatusOK, map[string]int{"status": status})
}

// AbuseIPDB endpoint
func (s *server) handleAbuseIP(w http.ResponseWriter, r *http.Request) {
    var req urlRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
        return
    }
    status, _ := abuseIp.CheckURLInAbuseIPDB(req.URL)
    writeJSON(w, http.StatusOK, map[string]int{"status": status})
}

// WHOIS endpoint (domain age risk)
func (s *server) handleWhois(w http.ResponseWriter, r *http.Request) {
    var req struct{
        Domain string `json:"domain"`
    }
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
        return
    }
    risk, err := whois.GetDomainAgeRiskPoint(req.Domain)
    if err != nil {
        writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
        return
    }
    writeJSON(w, http.StatusOK, map[string]int{"risk_points": risk})
}

// Simple in-memory token bucket rate limiter
type rateLimiter struct {
    mu    sync.Mutex
    buckets map[string]*bucket
    rate   float64        // tokens per second
    burst  float64        // max tokens
}

type bucket struct {
    tokens float64
    last   time.Time
}

func newRateLimiter(rate, burst float64) *rateLimiter {
    return &rateLimiter{
        buckets: make(map[string]*bucket),
        rate: rate,
        burst: burst,
    }
}

func (rl *rateLimiter) allow(key string) bool {
    rl.mu.Lock()
    defer rl.mu.Unlock()
    b, ok := rl.buckets[key]
    now := time.Now()
    if !ok {
        rl.buckets[key] = &bucket{tokens: rl.burst - 1, last: now}
        return true
    }
    // Refill
    elapsed := now.Sub(b.last).Seconds()
    b.tokens = min(rl.burst, b.tokens+elapsed*rl.rate)
    b.last = now
    if b.tokens >= 1 {
        b.tokens -= 1
        return true
    }
    return false
}

func min(a, b float64) float64 { if a < b { return a }; return b }

func (s *server) withRateLimit(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        key := r.Header.Get("X-Api-Key")
        if key == "" {
            // fallback to remote IP (strip port)
            host := r.RemoteAddr
            if i := strings.LastIndex(host, ":"); i != -1 { host = host[:i] }
            key = "ip:" + host
        } else {
            key = "key:" + key
        }
        if s.limiter != nil && !s.limiter.allow(key) {
            writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
            return
        }
        next.ServeHTTP(w, r)
    }
}

// CORS middleware
func (s *server) withCORS(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Access-Control-Allow-Origin", "*")
        w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        w.Header().Set("Access-Control-Allow-Headers", "Content-Type,Authorization,X-Api-Key")
        if r.Method == http.MethodOptions {
            w.WriteHeader(http.StatusNoContent)
            return
        }
        next.ServeHTTP(w, r)
    })
}

func (s *server) routes() http.Handler {
    mux := http.NewServeMux()
    mux.HandleFunc("/healthz", s.handleHealth)
    // Analysis endpoint
    mux.HandleFunc("/api/analyze", s.withRateLimit(s.auth(func(w http.ResponseWriter, r *http.Request) {
        var req AnalysisRequest
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
            return
        }
        res, err := s.analyzeURL(req.URL, LoadConfig())
        if err != nil {
            writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
            return
        }
        writeJSON(w, http.StatusOK, res)
    })))
    mux.HandleFunc("/api/ipqs", s.withRateLimit(s.auth(s.handleIPQS)))
    mux.HandleFunc("/api/usom", s.withRateLimit(s.auth(s.handleUSOM)))
    mux.HandleFunc("/api/googlesb", s.withRateLimit(s.auth(s.handleGoogleSB)))
    mux.HandleFunc("/api/virustotal", s.withRateLimit(s.auth(s.handleVirusTotal)))
    mux.HandleFunc("/api/abuseip", s.withRateLimit(s.auth(s.handleAbuseIP)))
    mux.HandleFunc("/api/whois", s.withRateLimit(s.auth(s.handleWhois)))

    // Static web UI: prefer ./backend/static (dev), else ./static (container)
    staticDir := "backend/static"
    if info, err := os.Stat(staticDir); err != nil || !info.IsDir() {
        if err != nil {
            log.Printf("Static check for %s failed: %v", staticDir, err)
        } else {
            log.Printf("Static path %s is not a directory", staticDir)
        }
        if info2, err2 := os.Stat("static"); err2 == nil && info2.IsDir() {
            staticDir = "static"
        }
    }
    log.Printf("Static directory resolved to: %s", staticDir)
    fs := http.FileServer(http.Dir(staticDir))
    mux.HandleFunc("/__staticcheck", func(w http.ResponseWriter, r *http.Request) {
        type resp struct{ Dir string `json:"dir"`; Index bool `json:"index_exists"` }
        _, err := os.Stat(filepath.Join(staticDir, "index.html"))
        writeJSON(w, http.StatusOK, resp{Dir: staticDir, Index: err == nil})
    })
    mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
        if r.URL.Path == "/" {
            http.ServeFile(w, r, filepath.Join(staticDir, "index.html"))
            return
        }
        fs.ServeHTTP(w, r)
    })
    return s.withCORS(mux)
}

// Start runs the backend HTTP server
func Start() {
    _ = godotenv.Load()
    serviceToken := os.Getenv("SERVICE_TOKEN")
    if serviceToken == "" {
        log.Println("Warning: SERVICE_TOKEN not set; server will reject all requests")
    }
    addr := os.Getenv("BACKEND_ADDR")
    if addr == "" {
        addr = ":8080"
    }
    // Load API keys from env: API_KEYS="key1,key2,..."
    apiKeys := map[string]struct{}{}
    if v := os.Getenv("API_KEYS"); v != "" {
        for _, k := range strings.Split(v, ",") {
            k = strings.TrimSpace(k)
            if k != "" { apiKeys[k] = struct{}{} }
        }
    }
    // Rate limiter defaults: 5 rps burst 10
    rl := newRateLimiter(5, 10)

    s := &server{serviceToken: serviceToken, apiKeys: apiKeys, limiter: rl}
    log.Printf("Backend listening on %s", addr)
    srv := &http.Server{
        Addr:         addr,
        Handler:      s.routes(),
        ReadTimeout:  10 * time.Second,
        WriteTimeout: 30 * time.Second,
        IdleTimeout:  60 * time.Second,
    }
    if err := srv.ListenAndServe(); err != nil {
        log.Fatal(err)
    }
}
