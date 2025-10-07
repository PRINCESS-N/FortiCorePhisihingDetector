package backend

import (
    "crypto/tls"
    "errors"
    "net"
    "net/http"
    "net/url"
    "strings"
    "time"

    "golang.org/x/net/idna"
    "golang.org/x/net/publicsuffix"
)

type Normalized struct {
    URL            *url.URL
    RegisteredDomain string
    Path           string
    Query          url.Values
}

// stripTrackingParams removes common tracking parameters and benign keys for known platforms
func stripTrackingParams(u *url.URL) url.Values {
    q := u.Query()
    cleaned := url.Values{}
    for key, vals := range q {
        lk := strings.ToLower(key)
        if strings.HasPrefix(lk, "utm_") || lk == "gclid" || lk == "fbclid" || lk == "ref" {
            continue
        }
        // Allow common benign YouTube params
        if strings.Contains(strings.ToLower(u.Hostname()), "youtube.com") {
            if lk == "v" || lk == "list" || lk == "index" || lk == "t" {
                cleaned[key] = vals
                continue
            }
        }
        cleaned[key] = vals
    }
    return cleaned
}

func NormalizeURL(raw string) (Normalized, error) {
    u, err := url.Parse(raw)
    if err != nil {
        return Normalized{}, err
    }
    u.Scheme = strings.ToLower(u.Scheme)
    u.Host = strings.ToLower(u.Host)
    u.Path = strings.TrimRight(u.Path, "/")
    // IDNA map host
    asciiHost, _ := idna.ToASCII(u.Hostname())
    if asciiHost != "" {
        if port := u.Port(); port != "" {
            u.Host = asciiHost + ":" + port
        } else {
            u.Host = asciiHost
        }
    }
    // Registered domain
    eTLD, _ := publicsuffix.EffectiveTLDPlusOne(u.Hostname())
    // Strip tracking parameters
    filtered := stripTrackingParams(u)
    u.RawQuery = filtered.Encode()
    return Normalized{URL: u, RegisteredDomain: eTLD, Path: u.EscapedPath(), Query: filtered}, nil
}

func ResolveRedirects(raw string, maxRedirect int) (string, []string, error) {
    chain := []string{raw}
    client := &http.Client{
        Timeout: 5 * time.Second,
        CheckRedirect: func(req *http.Request, via []*http.Request) error {
            if len(via) >= maxRedirect {
                return errors.New("max redirects reached")
            }
            chain = append(chain, req.URL.String())
            return nil
        },
    }
    methodOrder := []string{"HEAD", "GET"}
    var lastURL = raw
    for _, method := range methodOrder {
        req, err := http.NewRequest(method, lastURL, nil)
        if err != nil {
            return lastURL, chain, err
        }
        res, err := client.Do(req)
        if err != nil {
            if ue, ok := err.(*url.Error); ok && ue.Err != nil && strings.Contains(ue.Err.Error(), "max redirects") {
                break
            }
            return lastURL, chain, err
        }
        res.Body.Close()
        lastURL = chain[len(chain)-1]
        if len(chain) == 1 { // no redirect occurred
            break
        }
    }
    return chain[len(chain)-1], chain, nil
}

type TLSInfo struct {
    Issuer    string
    Subject   string
    NotBefore time.Time
    NotAfter  time.Time
    SANs      []string
}

func CheckTLS(u *url.URL) (bool, TLSInfo, error) {
    host := u.Hostname()
    port := u.Port()
    if port == "" {
        port = "443"
    }
    conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(host, port), &tls.Config{ServerName: host})
    if err != nil {
        return false, TLSInfo{}, err
    }
    defer conn.Close()
    cs := conn.ConnectionState()
    if len(cs.PeerCertificates) == 0 {
        return false, TLSInfo{}, nil
    }
    cert := cs.PeerCertificates[0]
    info := TLSInfo{
        Issuer:    cert.Issuer.CommonName,
        Subject:   cert.Subject.CommonName,
        NotBefore: cert.NotBefore,
        NotAfter:  cert.NotAfter,
    }
    for _, dns := range cert.DNSNames {
        info.SANs = append(info.SANs, dns)
    }
    // Basic validity check
    now := time.Now()
    valid := now.After(cert.NotBefore) && now.Before(cert.NotAfter)
    return valid, info, nil
}

func IsPunycode(host string) bool {
    return strings.HasPrefix(strings.ToLower(host), "xn--")
}


