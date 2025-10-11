package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/joho/godotenv"
)

type Client struct {
	BaseURL      string
	ServiceToken string
	APIKey       string
	httpClient   *http.Client
}

type urlRequest struct {
	URL string `json:"url"`
}

func New() *Client {
	_ = godotenv.Load()
	base := os.Getenv("BACKEND_BASE_URL")
	if base == "" {
		base = "http://localhost:8080"
	}
	return &Client{
		BaseURL:      base,
		ServiceToken: os.Getenv("SERVICE_TOKEN"),
		APIKey:       os.Getenv("CLIENT_API_KEY"),
		httpClient:   &http.Client{Timeout: 25 * time.Second},
	}
}

func (c *Client) doJSON(path string, reqBody interface{}, out interface{}) error {
	body, _ := json.Marshal(reqBody)
	req, err := http.NewRequest("POST", c.BaseURL+path, bytes.NewBuffer(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// Prefer X-Api-Key if present; fall back to Bearer for admin/internal calls
	if c.APIKey != "" {
		req.Header.Set("X-Api-Key", c.APIKey)
	} else if c.ServiceToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.ServiceToken)
	} else {
		return fmt.Errorf("no client credentials set: set CLIENT_API_KEY or SERVICE_TOKEN")
	}
	res, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 400 {
		return fmt.Errorf("backend error: %s", res.Status)
	}
	if out != nil {
		return json.NewDecoder(res.Body).Decode(out)
	}
	return nil
}

func (c *Client) IPQS(url string) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := c.doJSON("/api/ipqs", urlRequest{URL: url}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) USOM(url string) (bool, interface{}, error) {
	var out struct {
		Found  bool        `json:"found"`
		Models interface{} `json:"models"`
	}
	if err := c.doJSON("/api/usom", urlRequest{URL: url}, &out); err != nil {
		return false, nil, err
	}
	return out.Found, out.Models, nil
}

func (c *Client) GoogleSB(url string) (int, error) {
	var out struct{ Status int `json:"status"` }
	if err := c.doJSON("/api/googlesb", urlRequest{URL: url}, &out); err != nil {
		return 0, err
	}
	return out.Status, nil
}

func (c *Client) VirusTotal(url string) (int, error) {
	var out struct{ Status int `json:"status"` }
	if err := c.doJSON("/api/virustotal", urlRequest{URL: url}, &out); err != nil {
		return 0, err
	}
	return out.Status, nil
}

func (c *Client) AbuseIP(url string) (int, error) {
	var out struct{ Status int `json:"status"` }
	if err := c.doJSON("/api/abuseip", urlRequest{URL: url}, &out); err != nil {
		return 0, err
	}
	return out.Status, nil
}

func (c *Client) Whois(domain string) (int, error) {
	var out struct{ RiskPoints int `json:"risk_points"` }
	body := map[string]string{"domain": domain}
	if err := c.doJSON("/api/whois", body, &out); err != nil {
		return 0, err
	}
	return out.RiskPoints, nil
}

// Analyze calls the backend scoring endpoint
type AnalysisResult struct {
    RiskScore  float64                `json:"risk_score"`
    Confidence float64               `json:"confidence"`
    Details    map[string]interface{} `json:"details"`
    Chain      []string               `json:"redirect_chain"`
    FinalURL   string                 `json:"final_url"`
}

func (c *Client) Analyze(u string) (AnalysisResult, error) {
    var out AnalysisResult
    body := map[string]string{"url": u}
    if err := c.doJSON("/api/analyze", body, &out); err != nil {
        return AnalysisResult{}, err
    }
    return out, nil
}


