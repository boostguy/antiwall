package edgeway

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// PolicyMode is the CLI/settings switch (-policy) that enables or disables the
// "forced-fallback" domain group:
//   - PolicyWork ("work" / "1"): active — domains in the forced-fallback group
//     skip direct break and route directly through the upstream proxy.
//   - PolicyNone ("none" / "2"): disabled — all non-bypass domains try direct
//     break first and only fall back to upstream on failure.
type PolicyMode string

const (
	PolicyWork PolicyMode = "work"
	PolicyNone PolicyMode = "none"
)

// ParsePolicyMode parses -policy values ("1"/"work" or "2"/"none").
func ParsePolicyMode(raw string) (PolicyMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "1", "work":
		return PolicyWork, nil
	case "2", "none":
		return PolicyNone, nil
	default:
		return "", fmt.Errorf("unknown policy %q (use 1/work or 2/none)", raw)
	}
}

// defaultForcedFallbackDomains are routed directly to Tier-3 fallback (when
// an upstream proxy is configured and PolicyMode == PolicyWork) because they
// either geo-restrict mainland China egress IPs or have hard-blocked IP ranges.
var defaultForcedFallbackDomains = []string{
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	"claude.ai",
	"anthropic.com",
	// Google Gemini / Gemini in Chrome (Glic) / AI Studio / Antigravity (agy) / Cloud Code
	"gemini.google.com",
	"gemini.gstatic.com",
	"geminiweb-pa.clients6.google.com",
	"bard.google.com",
	"deepmind.google",
	"generativeai.google",
	"makersuite.google.com",
	"aistudio.google.com",
	"notebooklm.google.com",
	"notebooklm.google",
	"generativelanguage.googleapis.com",
	"aiplatform.googleapis.com",
	"alkalimakersuite-pa.clients6.google.com",
	"alkalimakersuiteapplets.pa.clients6.google.com",
	"optimizationguide-pa.googleapis.com",
	"accountcapabilities-pa.googleapis.com",
	"clientservices.googleapis.com",
	"robinfrontend-pa.googleapis.com",
	"geller-pa.googleapis.com",
	"aisandbox-pa.googleapis.com",
	"waa-pa.clients6.google.com",
	"jnn-pa.googleapis.com",
	"signaler-pa.clients6.google.com",
	"oauthaccountmanager.googleapis.com",
	"antigravity.google",
	"antigravity.googleapis.com",
	"antigravity-pa.googleapis.com",
	"daily-antigravity-pa.googleapis.com",
	"cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.googleapis.com",
	"autopush-cloudcode-pa.googleapis.com",
	"staging-cloudcode-pa.googleapis.com",
	"cloudaicompanion.googleapis.com",
	"aicode.googleapis.com",
	"jetski-webchannel.googleapis.com",
	"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
	"antigravity-auto-updater-974169037036.us-central1.run.app",
	"oauth2.googleapis.com",
	"proactivebackend-pa.googleapis.com",
	"labs.google",
	"jules.google.com",
	"copilot.github.com",
	"githubcopilot.com",
	"copilot-proxy.githubusercontent.com",
	"githubnext.com",
	"webpubsub.azure.com",
	"cursor.sh",
	"cursor.com",
	"perplexity.ai",
	"telegram.org",
	"t.me",
	"discord.com",
	"discordapp.com",
	// Proton Mail
	"proton.me",
	"protonmail.com",
	"protonmail.ch",
	"pm.me",
}

// defaultBlockedDomains are the built-in focus domains covering X/Twitter,
// Google web, and YouTube web/asset/streaming hosts.
var defaultBlockedDomains = []string{
	// X / Twitter
	"x.com",
	"twitter.com",
	"t.co",
	"twimg.com",
	// Google web & Play Store / APK download CDNs
	"google.com",
	"google.com.hk",
	"googleapis.com",
	"googleusercontent.com",
	"gstatic.com",
	"gvt1.com",
	"gvt2.com",
	"gvt3.com",
	"googlezip.net",
	"xn--ngstr-lra8j.com",
	// YouTube web & video
	"youtube.com",
	"youtu.be",
	"youtube-nocookie.com",
	"ytimg.com",
	"googlevideo.com",
	"ggpht.com",
	"googlesyndication.com",
	"doubleclick.net",
}

// DefaultGoogleSeeds are bootstrap Google frontend (GFE) IPv4 edges.
var DefaultGoogleSeeds = []string{
	"142.251.153.2",
	"142.251.150.2",
	"142.251.155.2",
	"142.250.72.14",
	"142.250.72.2",
	"142.250.72.164",
	"142.250.72.196",
	"142.250.72.228",
}

// DefaultDNSServers are the recursive resolvers used for step-1 DNS evasion.
var DefaultDNSServers = []string{"8.8.8.8", "1.1.1.1"}

// domainMatches reports whether host equals a listed domain or is a subdomain of it.
func domainMatches(host, domain string) bool {
	return normDomainMatches(normalizeDomain(host), normalizeDomain(domain))
}

func normDomainMatches(h, d string) bool {
	if h == "" || d == "" {
		return false
	}
	if h == d {
		return true
	}
	return len(h) > len(d) && h[len(h)-len(d)-1] == '.' && strings.HasSuffix(h, d)
}

func isFocusDomain(host string, list []string) bool {
	h := normalizeDomain(host)
	if h == "" {
		return false
	}
	for _, d := range list {
		if normDomainMatches(h, normalizeDomain(d)) {
			return true
		}
	}
	return false
}

// DefaultFocusDomains returns a copy of the built-in focus domain list.
func DefaultFocusDomains() []string {
	return append([]string(nil), defaultBlockedDomains...)
}

func normalizeDomain(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".")
	return s
}

// NormalizeDomainInput cleans user-supplied domain or URL input (e.g.
// "https://api.example.com/v1", "*.example.com", "Example.COM:443") into a
// canonical lowercase domain name suitable for forced-fallback matching.
func NormalizeDomainInput(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("domain is empty")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("invalid domain or URL %q", raw)
		}
		s = u.Hostname()
	} else {
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
	}
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return "", fmt.Errorf("invalid domain %q (expected e.g. example.com)", raw)
	}
	if net.ParseIP(s) != nil {
		return "", fmt.Errorf("domain %q must be a hostname, not an IP address", raw)
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid domain %q", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("invalid domain %q", raw)
			}
		}
	}
	return s, nil
}

func isGoogleDomain(domain string) bool {
	d := normalizeDomain(domain)
	return d == "google.com" || d == "google" ||
		strings.HasPrefix(d, "google.") || strings.Contains(d, ".google.")
}

var googleEdgeSuffixes = []string{
	"youtube.com",
	"youtu.be",
	"youtube-nocookie.com",
	"ytimg.com",
	"ggpht.com",
	"gstatic.com",
	"googleapis.com",
	"googleusercontent.com",
	"gvt1.com",
	"gvt2.com",
	"gvt3.com",
	"googlezip.net",
	"xn--ngstr-lra8j.com",
	"googlesyndication.com",
	"doubleclick.net",
}

// googleVideoRedirectorSeeds serve redirector.googlevideo.com (ClientMapServer).
var googleVideoRedirectorSeeds = []string{
	"120.232.233.161",
	"120.232.233.160",
	"120.232.233.162",
	"120.232.233.163",
}

// googleEdgeSeedsV6 are verified Google frontend (GFE) IPv6 edges reachable
// directly on port 443 with TLS record-framing evasion. Using IPv6 for YouTube
// web/API ensures YouTube signs video playback URLs for the client's IPv6
// address, matching direct IPv6 connections to real *.googlevideo.com GGC
// clusters (whose IPv4 addresses are commonly IP-blocked).
var googleEdgeSeedsV6 = []string{
	"2001:4860:482d:d00::",
	"2001:4860:4827:e00::",
	"2001:4860:4826:d00::",
	"2001:4860:482d:e00::",
	"2001:4860:482c:d00::",
	"2001:4860:482a:d00::",
	"2001:4860:4829:e00::",
	"2001:4860:482b:e00::",
	"2001:4860:4827:d00::",
}

// IsGoogleVideoDomain reports whether domain is a YouTube video streaming or
// GGC cache host (*.googlevideo.com, *.c.youtube.com) served by GVS/GGC servers
// rather than GFE web frontends.
func IsGoogleVideoDomain(domain string) bool {
	return domainMatches(domain, "googlevideo.com") || domainMatches(domain, "c.youtube.com")
}

// IsGoogleGGCDomain reports whether domain is a Google Global Cache (GGC) node,
// including YouTube video caches (*.googlevideo.com, *.c.youtube.com) and Play
// Store / Google download cache nodes (e.g. rr5---sn-oji3bc-5m.gvt1.com).
// GGC nodes must never fall back to generic GFE web frontend seeds.
func IsGoogleGGCDomain(domain string) bool {
	if IsGoogleVideoDomain(domain) {
		return true
	}
	d := normalizeDomain(domain)
	first, _, ok := strings.Cut(d, ".")
	if !ok || !strings.Contains(first, "---sn-") {
		return false
	}
	for _, s := range []string{"gvt1.com", "gvt2.com", "gvt3.com", "xn--ngstr-lra8j.com"} {
		if domainMatches(d, s) {
			return true
		}
	}
	return false
}

var xDomains = []string{
	"x.com",
	"twitter.com",
	"t.co",
	"twimg.com",
	"twtrdns.net",
}

// IsXDomain reports whether domain belongs to the X / Twitter namespace.
func IsXDomain(domain string) bool {
	for _, d := range xDomains {
		if domainMatches(domain, d) {
			return true
		}
	}
	return false
}

var xSiblingDomains = []string{
	"x.com",
	"www.x.com",
	"api.x.com",
	"twitter.com",
	"t.co",
	"pbs.twimg.com",
	"abs.twimg.com",
	"video.twimg.com",
}

// xEdgeSeeds are verified Cloudflare anycast edges serving x.com and twimg.com.
var xEdgeSeeds = []string{
	"104.18.39.145",
	"104.18.39.161",
	"104.18.39.81",
	"104.18.39.225",
	"172.64.150.129",
	"172.64.148.197",
	"104.18.36.146",
	"172.64.151.110",
	"104.18.37.127",
	"104.18.39.59",
	"162.159.140.229",
	"172.66.0.227",
}

// IsGitHubWebDomain reports whether domain is served by GitHub's main web
// frontend edges (github.com / www.github.com).
func IsGitHubWebDomain(domain string) bool {
	d := normalizeDomain(domain)
	return d == "github.com" || d == "www.github.com"
}

// IsGitHubDomain reports whether domain belongs to GitHub's core web, API,
// asset, or user-content namespaces (github.com, githubusercontent.com,
// githubassets.com) so it gets GitHub's SNI-split TLS group and fast hedging.
func IsGitHubDomain(domain string) bool {
	d := normalizeDomain(domain)
	return domainMatches(d, "github.com") ||
		domainMatches(d, "githubusercontent.com") ||
		domainMatches(d, "githubassets.com")
}

// githubWebSeeds are official GitHub web frontend IPs ordered by measured APAC
// latency from China (~70ms TCP / ~570-640ms full page load) before JP/IN/AU/US/EU
// fallbacks. DNS returns only one IP at a time, which is frequently throttled or
// suffers SYN loss, so seeding multiple APAC edges lets edgeway hedge instantly.
var githubWebSeeds = []string{
	"20.247.166.64",  // Southeast Asia (~74ms TCP)
	"20.6.7.17",      // Asia (~73ms TCP)
	"20.205.243.166", // Singapore (~76ms TCP)
	"57.155.223.240", // Asia (~70ms TCP)
	"20.27.177.113",  // Japan East (~118ms TCP)
	"20.207.73.82",   // India (~118ms TCP)
	"20.200.245.247", // Asia (~123ms TCP)
	"4.237.22.38",    // Australia East (~172ms TCP)
	"140.82.121.4",   // EU
	"140.82.112.3",   // US East
	"140.82.114.4",   // US West
}

// githubAPISeeds are verified official api.github.com edges (APAC first).
var githubAPISeeds = []string{
	"20.205.243.168", // Singapore
	"20.200.245.245", // Asia
	"20.207.73.85",   // India
	"20.27.177.116",  // Japan East
	"140.82.121.6",   // EU fallback
	"140.82.112.6",   // US East fallback
	"140.82.113.6",   // US East fallback
}

// githubCodeloadSeeds are verified official codeload.github.com edges (APAC first).
var githubCodeloadSeeds = []string{
	"20.205.243.165", // Singapore
	"20.6.7.16",      // Asia
	"57.155.223.241", // Asia
	"20.27.177.114",  // Japan East
	"20.207.73.88",   // India
	"20.200.245.246", // Asia
	"140.82.121.10",  // EU fallback
}

// githubAssetsSeeds are Fastly anycast edges for github.githubassets.com.
// The .110.x PoP is ~34ms TCP (~97-137ms TLS) from China, 2.5-3.3x faster than
// .108/.109/.111, so listing it first avoids getting stuck on slow DNS order.
var githubAssetsSeeds = []string{
	"185.199.110.154",
	"185.199.110.215",
	"185.199.108.215",
	"185.199.109.215",
	"185.199.111.215",
}

// githubUserContentSeeds are Fastly anycast edges for standard
// *.githubusercontent.com hosts (raw, avatars, objects, release-assets, camo,
// user-images). The .110.133 PoP is ~34ms TCP (~65ms TLS) from China.
var githubUserContentSeeds = []string{
	"185.199.110.133",
	"185.199.109.133",
	"185.199.111.133",
	"185.199.108.133",
}

// githubAliveSeeds and githubCollectorSeeds provide multi-IP failover pools
// for GitHub's US-hosted WebSocket/telemetry endpoints so single-IP SYN loss
// does not stall page loads for 1.5-2.5s.
var githubAliveSeeds = []string{
	"140.82.113.26",
	"140.82.114.25",
	"140.82.112.25",
	"140.82.114.26",
	"140.82.112.26",
}

var githubCollectorSeeds = []string{
	"140.82.114.22",
	"140.82.113.22",
	"140.82.112.22",
	"140.82.114.21",
	"140.82.112.21",
}

// githubFastlyUserContentHosts lists *.githubusercontent.com subdomains served
// by Fastly's 185.199.108-111.133 pool (excluding Azure/US-hosted services like
// copilot-proxy.githubusercontent.com and viewscreen.githubusercontent.com).
var githubFastlyUserContentHosts = map[string]bool{
	"raw.githubusercontent.com":                 true,
	"avatars.githubusercontent.com":             true,
	"avatars0.githubusercontent.com":            true,
	"avatars1.githubusercontent.com":            true,
	"avatars2.githubusercontent.com":            true,
	"avatars3.githubusercontent.com":            true,
	"objects.githubusercontent.com":             true,
	"release-assets.githubusercontent.com":      true,
	"camo.githubusercontent.com":                true,
	"user-images.githubusercontent.com":         true,
	"private-user-images.githubusercontent.com": true,
	"repository-images.githubusercontent.com":   true,
	"cloud.githubusercontent.com":               true,
	"media.githubusercontent.com":               true,
	"desktop.githubusercontent.com":             true,
}

// githubSeedsFor returns the verified fast APAC/Fastly IP seed list for a
// known GitHub service host, or nil for unseeded subdomains (which use DNS).
func githubSeedsFor(domain string) []string {
	d := normalizeDomain(domain)
	switch d {
	case "github.com", "www.github.com", "gist.github.com":
		return githubWebSeeds
	case "api.github.com":
		return githubAPISeeds
	case "codeload.github.com":
		return githubCodeloadSeeds
	case "github.githubassets.com":
		return githubAssetsSeeds
	case "alive.github.com":
		return githubAliveSeeds
	case "collector.github.com":
		return githubCollectorSeeds
	}
	if githubFastlyUserContentHosts[d] {
		return githubUserContentSeeds
	}
	return nil
}

func isYouTubeDomain(domain string) bool {
	for _, s := range []string{
		"youtube.com", "youtu.be", "youtube-nocookie.com",
		"ytimg.com", "googlevideo.com", "ggpht.com",
		"youtubei.googleapis.com",
	} {
		if domainMatches(domain, s) {
			return true
		}
	}
	return false
}

func isPlayStoreAPIDomain(domain string) bool {
	d := normalizeDomain(domain)
	switch d {
	case "play-fe.googleapis.com", "play.googleapis.com", "android.clients.google.com", "play.google.com":
		return true
	default:
		return false
	}
}

func prefersGoogleIPv6(domain string) bool {
	return isYouTubeDomain(domain) || isPlayStoreAPIDomain(domain)
}

// IsGoogleEdgeDomain reports whether the bootstrap Google edge IPs are relevant.
func IsGoogleEdgeDomain(domain string) bool {
	if IsGoogleGGCDomain(domain) {
		return false
	}
	if isGoogleDomain(domain) {
		return true
	}
	for _, s := range googleEdgeSuffixes {
		if domainMatches(domain, s) {
			return true
		}
	}
	return false
}
