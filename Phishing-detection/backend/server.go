package backend

import (
    "encoding/json"
    "log"
    "net/http"
    "os"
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
}

type urlRequest struct {
	URL string `json:"url"`
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		expected := "Bearer " + s.serviceToken
		if authHeader != expected {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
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

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
    // Analysis endpoint
    mux.HandleFunc("/api/analyze", s.auth(func(w http.ResponseWriter, r *http.Request) {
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
    }))
	mux.HandleFunc("/api/ipqs", s.auth(s.handleIPQS))
	mux.HandleFunc("/api/usom", s.auth(s.handleUSOM))
	mux.HandleFunc("/api/googlesb", s.auth(s.handleGoogleSB))
	mux.HandleFunc("/api/virustotal", s.auth(s.handleVirusTotal))
	mux.HandleFunc("/api/abuseip", s.auth(s.handleAbuseIP))
	mux.HandleFunc("/api/whois", s.auth(s.handleWhois))
	return mux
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
	s := &server{serviceToken: serviceToken}
	log.Printf("Backend listening on %s", addr)
	if err := http.ListenAndServe(addr, s.routes()); err != nil {
		log.Fatal(err)
	}
}


