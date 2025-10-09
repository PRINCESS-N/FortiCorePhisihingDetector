package netx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Cache entry with TTL
type subCacheEntry struct {
	subs map[string]struct{}
	exp  time.Time
}

var (
	subCache   = map[string]subCacheEntry{}
	subCacheMu sync.RWMutex
	subTTL     = 10 * time.Minute
)

// BaseDomain extracts eTLD+1 from a hostname (example: api.google.com -> google.com)
func BaseDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return d
}

// EnumerateSubdomains returns discovered subdomains of a given domain.
// It first tries subfinder (if installed), then falls back to DNS probing.
func EnumerateSubdomains(ctx context.Context, base string) (map[string]struct{}, error) {
	now := time.Now()
	base = strings.ToLower(strings.TrimSpace(base))
	if base == "" {
		return nil, errors.New("empty base domain")
	}

	// Cache check
	subCacheMu.RLock()
	if e, ok := subCache[base]; ok && e.exp.After(now) {
		subs := e.subs
		subCacheMu.RUnlock()
		return subs, nil
	}
	subCacheMu.RUnlock()

	found := make(map[string]struct{})

	// 1️⃣ Try Subfinder
	path := os.Getenv("SUBFINDER_PATH")
	if path == "" {
		common := []string{"/usr/local/bin/subfinder", "/usr/bin/subfinder", "subfinder"}
		for _, p := range common {
			if _, err := exec.LookPath(p); err == nil {
				path = p
				break
			}
		}
	}

	if path != "" {
		timeout := 30 * time.Second
		if t := os.Getenv("SUBFINDER_TIMEOUT"); t != "" {
			if dur, err := time.ParseDuration(t); err == nil {
				timeout = dur
			}
		}

		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		cmd := exec.CommandContext(cctx, path, "-silent", "-d", base)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] Failed to get subfinder stdout: %v\n", err)
		} else {
			if err := cmd.Start(); err != nil {
				fmt.Fprintf(os.Stderr, "[WARN] Failed to start subfinder: %v\n", err)
			} else {
				scanner := bufio.NewScanner(stdout)
				for scanner.Scan() {
					sub := strings.TrimSpace(scanner.Text())
					if sub != "" && strings.HasSuffix(sub, base) {
						found[sub] = struct{}{}
					}
				}
				cmd.Wait()
			}
		}
	}

	// 2️⃣ Fallback DNS brute-force if Subfinder empty
	if len(found) == 0 {
		prefixes := []string{
			"www", "mail", "login", "api", "cdn", "static",
			"auth", "sso", "m", "blog", "admin", "portal",
		}

		r := &net.Resolver{}
		for _, prefix := range prefixes {
			fqdn := prefix + "." + base
			cctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
			ips, err := r.LookupIP(cctx, "ip", fqdn)
			cancel()
			if err == nil && len(ips) > 0 {
				found[fqdn] = struct{}{}
				continue
			}

			cctx, cancel = context.WithTimeout(ctx, 800*time.Millisecond)
			cname, err := r.LookupCNAME(cctx, fqdn)
			cancel()
			if err == nil && cname != "" {
				found[fqdn] = struct{}{}
			}
		}
	}
// Cache the results if and only any is found
	if len(found) > 0 {
		subCacheMu.Lock()
		subCache[base] = subCacheEntry{subs: found, exp: now.Add(subTTL)}
		subCacheMu.Unlock()
		return found, nil
	}

	if len(found) == 0 {
		return found, errors.New("no subdomains found (subfinder or fallback failed)")
	}

	return found, nil
}
