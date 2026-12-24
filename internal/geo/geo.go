package geo

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type Info struct {
	Country     string
	CountryCode string
	Datacenter  string
}

type ipWhoResp struct {
	Success     bool   `json:"success"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	Connection  struct {
		Org string `json:"org"`
		ISP string `json:"isp"`
	} `json:"connection"`
}

type ipAPIResp struct {
	Status      string `json:"status"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
}

type ipAPICoResp struct {
	CountryName string `json:"country_name"`
	CountryCode string `json:"country_code"`
	Org         string `json:"org"`
	Error       bool   `json:"error"`
}

type cacheEntry struct {
	info     Info
	at       time.Time
	negative bool
}

var (
	cacheMu    sync.Mutex
	cache      = map[string]cacheEntry{}
	clientMu   sync.Mutex
	transports = map[string]*http.Transport{}
)

const (
	maxGeoCacheEntries = 2048
	geoPosTTL          = 24 * time.Hour
	geoNegTTL          = 5 * time.Minute
)

func unknown() Info {
	return Info{Country: "Unknown", CountryCode: "", Datacenter: "Unknown"}
}

func makeClient(socksProxy string) *http.Client {
	key := strings.TrimSpace(socksProxy)
	clientMu.Lock()
	tr, ok := transports[key]
	if !ok {
		if len(transports) > 16 {
			for k, old := range transports {
				old.CloseIdleConnections()
				delete(transports, k)
			}
		}
		tr = &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
			TLSHandshakeTimeout: 4 * time.Second,
		}
		if key != "" {
			sp := key
			if !strings.Contains(sp, "://") {
				sp = "socks5h://" + sp
			}
			if u, err := url.Parse(sp); err == nil {
				tr.Proxy = http.ProxyURL(u)
			}
		}
		transports[key] = tr
	}
	clientMu.Unlock()
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
	}
}

func queryProviders(client *http.Client, ipStr string) (Info, bool) {
	esc := url.PathEscape(ipStr)

	// Provider 1: ipwho.is
	if resp, err := client.Get("https://ipwho.is/" + esc); err == nil {
		var d ipWhoResp
		var decErr error
		if resp.StatusCode == http.StatusOK {
			decErr = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&d)
		} else {
			decErr = io.EOF
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if decErr == nil && d.Success && strings.TrimSpace(d.Country) != "" {
			dc := strings.TrimSpace(d.Connection.Org)
			if dc == "" {
				dc = strings.TrimSpace(d.Connection.ISP)
			}
			if dc == "" {
				dc = "Unknown DC"
			}
			return Info{
				Country:     strings.TrimSpace(d.Country),
				CountryCode: strings.ToUpper(strings.TrimSpace(d.CountryCode)),
				Datacenter:  dc,
			}, true
		}
	}

	// Provider 2: ip-api.com
	if resp, err := client.Get("http://ip-api.com/json/" + esc + "?fields=status,country,countryCode,isp,org"); err == nil {
		var d ipAPIResp
		var decErr error
		if resp.StatusCode == http.StatusOK {
			decErr = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&d)
		} else {
			decErr = io.EOF
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if decErr == nil && strings.EqualFold(d.Status, "success") && strings.TrimSpace(d.Country) != "" {
			dc := strings.TrimSpace(d.Org)
			if dc == "" {
				dc = strings.TrimSpace(d.ISP)
			}
			if dc == "" {
				dc = "Unknown DC"
			}
			return Info{
				Country:     strings.TrimSpace(d.Country),
				CountryCode: strings.ToUpper(strings.TrimSpace(d.CountryCode)),
				Datacenter:  dc,
			}, true
		}
	}

	// Provider 3: ipapi.co
	if resp, err := client.Get("https://ipapi.co/" + esc + "/json/"); err == nil {
		var d ipAPICoResp
		var decErr error
		if resp.StatusCode == http.StatusOK {
			decErr = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&d)
		} else {
			decErr = io.EOF
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if decErr == nil && !d.Error && strings.TrimSpace(d.CountryName) != "" {
			dc := strings.TrimSpace(d.Org)
			if dc == "" {
				dc = "Unknown DC"
			}
			return Info{
				Country:     strings.TrimSpace(d.CountryName),
				CountryCode: strings.ToUpper(strings.TrimSpace(d.CountryCode)),
				Datacenter:  dc,
			}, true
		}
	}

	return unknown(), false
}

func putGeoCache(key string, info Info, negative bool) {
	now := time.Now()
	cacheMu.Lock()
	if len(cache) >= maxGeoCacheEntries {
		for k, v := range cache {
			ttl := geoPosTTL
			if v.negative {
				ttl = geoNegTTL
			}
			if now.Sub(v.at) >= ttl {
				delete(cache, k)
			}
		}
		if len(cache) >= maxGeoCacheEntries {
			for k := range cache {
				delete(cache, k)
				if len(cache) < maxGeoCacheEntries*3/4 {
					break
				}
			}
		}
	}
	cache[key] = cacheEntry{info: info, at: now, negative: negative}
	cacheMu.Unlock()
}

// Lookup accepts an IP or hostname without a proxy.
func Lookup(host string) Info {
	return LookupWithProxy(host, "")
}

// LookupWithProxy resolves host and queries GeoIP providers (using socksProxy if provided,
// with automatic direct fallback if the proxy fails).
func LookupWithProxy(host, socksProxy string) Info {
	return lookupInternal(host, socksProxy, false)
}

// ForceLookupWithProxy bypasses the in-memory cache for manual re-checks.
func ForceLookupWithProxy(host, socksProxy string) Info {
	return lookupInternal(host, socksProxy, true)
}

func lookupInternal(host, socksProxy string, force bool) Info {
	host = strings.TrimSpace(host)
	if host == "" {
		return unknown()
	}
	if strings.EqualFold(host, "localhost") {
		return Info{Country: "Local", CountryCode: "", Datacenter: "Localhost"}
	}

	ip := net.ParseIP(host)
	if ip == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			return unknown()
		}
		ip = addrs[0].IP
		for _, a := range addrs {
			if a.IP.To4() != nil {
				ip = a.IP
				break
			}
		}
	}

	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return Info{Country: "Private network", CountryCode: "", Datacenter: "Local"}
	}

	key := ip.String()
	if !force {
		now := time.Now()
		cacheMu.Lock()
		if v, ok := cache[key]; ok {
			ttl := geoPosTTL
			if v.negative {
				ttl = geoNegTTL
			}
			if now.Sub(v.at) < ttl {
				cacheMu.Unlock()
				return v.info
			}
			delete(cache, key)
		}
		cacheMu.Unlock()
	}

	if strings.TrimSpace(socksProxy) != "" {
		if info, ok := queryProviders(makeClient(socksProxy), key); ok {
			putGeoCache(key, info, false)
			return info
		}
	}
	if info, ok := queryProviders(makeClient(""), key); ok {
		putGeoCache(key, info, false)
		return info
	}
	u := unknown()
	putGeoCache(key, u, true)
	return u
}
