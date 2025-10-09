package netx

import (
    "context"
    "errors"
    "fmt"
    "io"
    "net"
    neturl "net/url"
    "net/http"
    "time"
)

type DNSError struct {
    Type    string
    Details map[string]string
}

func (e DNSError) Error() string { return e.Type }

func ResolveWithFallback(host string, resolvers []string) ([]net.IP, error) {
    details := map[string]string{}
    ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
    defer cancel()
    for _, r := range resolvers {
        dialer := &net.Dialer{Timeout: 1 * time.Second}
        resolver := &net.Resolver{
            PreferGo: true,
            Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
                return dialer.DialContext(ctx, "udp", net.JoinHostPort(r, "53"))
            },
        }
        ips, err := resolver.LookupIP(ctx, "ip", host)
        if err == nil && len(ips) > 0 { return ips, nil }
        if err != nil { details[r] = err.Error() } else { details[r] = "no_ips" }
    }
    return nil, DNSError{Type: "dns_failure", Details: details}
}

type HTTPError struct {
    Type       string
    StatusCode int
    Err        error
}

func (e HTTPError) Error() string {
    if e.StatusCode > 0 { return fmt.Sprintf("%s:%d %v", e.Type, e.StatusCode, e.Err) }
    return fmt.Sprintf("%s:%v", e.Type, e.Err)
}

func SafeGet(url string, resolvers []string) ([]byte, *http.Response, error) {
    // Resolve first
    host := ""
    if u, err := neturl.Parse(url); err == nil { host = u.Hostname() }
    if host != "" {
        if _, err := ResolveWithFallback(host, resolvers); err != nil {
            return nil, nil, HTTPError{Type: "dns_error", Err: err}
        }
    }
    client := &http.Client{Timeout: 5 * time.Second}
    backoff := []time.Duration{200 * time.Millisecond, 600 * time.Millisecond, 1800 * time.Millisecond}
    var lastErr error
    for i := 0; i < 3; i++ {
        resp, err := client.Get(url)
        if err == nil {
            defer resp.Body.Close()
            body, rerr := io.ReadAll(resp.Body)
            if rerr != nil { return nil, resp, HTTPError{Type: "tcp_error", Err: rerr} }
            if resp.StatusCode >= 400 { return body, resp, HTTPError{Type: "http_status", StatusCode: resp.StatusCode, Err: errors.New(resp.Status)} }
            return body, resp, nil
        }
        lastErr = err
        time.Sleep(backoff[i])
    }
    if nerr, ok := lastErr.(net.Error); ok && nerr.Timeout() { return nil, nil, HTTPError{Type: "tcp_error", Err: lastErr} }
    return nil, nil, HTTPError{Type: "tls_error", Err: lastErr}
}


