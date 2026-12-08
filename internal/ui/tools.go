package ui

import (
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// toolLink is one entry in the castle switcher. The switcher is deliberately
// static: links, not a proxy. Gatehouse must never fetch another tool on behalf
// of a remote session, because that would turn its loopback UI into a path into
// unauthenticated local services.
type toolLink struct {
	Name    string
	Role    string
	URL     string
	Current bool
}

type toolsConfig struct {
	Tools []struct {
		Name string `json:"name"`
		Role string `json:"role"`
		URL  string `json:"url"`
	} `json:"tools"`
}

const defaultBarbicanURL = "http://localhost:4138/"

func defaultTools() []toolLink {
	return []toolLink{
		{Name: "gatehouse", Role: "human gate", URL: "/", Current: true},
		{Name: "barbican", Role: "command guard", URL: defaultBarbicanURL},
	}
}

// toolsPath is the optional user override. It lives outside the state root so
// it is a castle map, not part of a single serve's state.
func toolsPath() string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "gatehouse", "tools.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "gatehouse", "tools.json")
}

// normalizeToolURL accepts a relative path or an absolute http(s) URL. It
// rejects javascript:, data:, file:, and other schemes.
func normalizeToolURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") {
			return "", false // protocol-relative would escape the origin
		}
		return raw, true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	if u.Host == "" {
		return "", false
	}
	return u.String(), true
}

func isLoopbackURL(raw string) bool {
	if strings.HasPrefix(raw, "/") {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// loadTools reads the optional tools.json, ensures gatehouse is present, and
// hides loopback-only tools from a remote session. A remote browser's
// 127.0.0.1 is the phone, not this machine.
func loadTools(remote bool) []toolLink {
	links := defaultTools()

	if path := toolsPath(); path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var cfg toolsConfig
			if json.Unmarshal(data, &cfg) == nil && len(cfg.Tools) > 0 {
				links = links[:0]
				for _, item := range cfg.Tools {
					name := strings.TrimSpace(item.Name)
					if name == "" {
						continue
					}
					target, ok := normalizeToolURL(item.URL)
					if !ok {
						continue
					}
					links = append(links, toolLink{Name: name, Role: strings.TrimSpace(item.Role), URL: target})
				}
			}
		}
	}

	found := false
	for i := range links {
		if links[i].Name == "gatehouse" || links[i].URL == "/" {
			links[i].Name = "gatehouse"
			links[i].URL = "/"
			if links[i].Role == "" {
				links[i].Role = "human gate"
			}
			links[i].Current = true
			found = true
		}
	}
	if !found {
		links = append([]toolLink{{Name: "gatehouse", Role: "human gate", URL: "/", Current: true}}, links...)
	}

	if remote {
		out := links[:0]
		for _, link := range links {
			if link.Current || !isLoopbackURL(link.URL) {
				out = append(out, link)
			}
		}
		links = out
	}
	return links
}
