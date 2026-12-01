package target

import (
	"net"
	"strings"
)

// blacklistedTLDExtensions rejects dot-separated tokens whose final label is a
// common file extension or JS/DOM property name rather than a domain TLD.
var blacklistedTLDExtensions = map[string]bool{
	"js": true, "jsx": true, "ts": true, "tsx": true, "go": true, "py": true, "rb": true,
	"pl": true, "php": true, "java": true, "class": true, "jar": true, "rs": true, "c": true,
	"cpp": true, "h": true, "cs": true, "swift": true, "kt": true, "sh": true, "bat": true,
	"cmd": true, "ps1": true,
	"html": true, "htm": true, "xhtml": true, "css": true, "scss": true, "sass": true,
	"less": true, "json": true, "xml": true, "yaml": true, "yml": true, "csv": true,
	"tsv": true, "md": true, "markdown": true, "rst": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "svg": true,
	"ico": true, "bmp": true, "tiff": true, "tif": true, "psd": true, "ai": true,
	"mp4": true, "mkv": true, "avi": true, "mov": true, "webm": true, "flv": true,
	"mp3": true, "wav": true, "flac": true, "ogg": true, "m4a": true, "aac": true,
	"zip": true, "tar": true, "gz": true, "tgz": true, "rar": true, "7z": true,
	"bz2": true, "xz": true, "zipx": true, "cab": true,
	"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "ppt": true,
	"pptx": true, "txt": true, "rtf": true, "odt": true, "ods": true, "odp": true,
	"exe": true, "dll": true, "so": true, "dylib": true, "bin": true, "msi": true,
	"app": true, "apk": true, "sys": true, "drv": true,
	"conf": true, "config": true, "ini": true, "env": true, "db": true, "sqlite": true,
	"sql": true, "bak": true, "tmp": true, "temp": true, "log": true, "err": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true,
	"host": true, "hostname": true, "href": true, "port": true, "name": true, "type": true,
	"value": true, "id": true, "data": true, "settings": true, "length": true,
	"fn": true, "init": true, "props": true, "state": true, "selector": true, "selectors": true,
}

// IsLocalIP reports whether an IP address is a local or reserved address.
func IsLocalIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	if ip.IsLoopback() {
		return true
	}

	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}

	if ip.To4() != nil {
		// Allow private IPs (10/8, 172.16/12, 192.168/16): common on internal nets.
		if ip.IsPrivate() {
			return false
		}
		// Block 0/8, 127/8, 169.254/16, 224.0.0.0/4, 240.0.0.0/4, 255.255.255.255.
		if strings.HasPrefix(ipStr, "0.") ||
			strings.HasPrefix(ipStr, "127.") ||
			strings.HasPrefix(ipStr, "169.254.") ||
			strings.HasPrefix(ipStr, "224.") ||
			strings.HasPrefix(ipStr, "225.") ||
			strings.HasPrefix(ipStr, "226.") ||
			strings.HasPrefix(ipStr, "227.") ||
			strings.HasPrefix(ipStr, "228.") ||
			strings.HasPrefix(ipStr, "229.") ||
			strings.HasPrefix(ipStr, "230.") ||
			strings.HasPrefix(ipStr, "231.") ||
			strings.HasPrefix(ipStr, "232.") ||
			strings.HasPrefix(ipStr, "233.") ||
			strings.HasPrefix(ipStr, "234.") ||
			strings.HasPrefix(ipStr, "235.") ||
			strings.HasPrefix(ipStr, "236.") ||
			strings.HasPrefix(ipStr, "237.") ||
			strings.HasPrefix(ipStr, "238.") ||
			strings.HasPrefix(ipStr, "239.") ||
			strings.HasPrefix(ipStr, "240.") ||
			ipStr == "255.255.255.255" {
			return true
		}
	}

	if ip.To4() == nil {
		// Block ::1 (loopback), fe00::/8 (site-local), fe80::/10 (link-local), ff00::/8 (multicast).
		if ipStr == "::1" ||
			strings.HasPrefix(ipStr, "fe00:") ||
			strings.HasPrefix(ipStr, "fe80:") ||
			strings.HasPrefix(ipStr, "fe90:") ||
			strings.HasPrefix(ipStr, "fea0:") ||
			strings.HasPrefix(ipStr, "feb0:") ||
			strings.HasPrefix(ipStr, "ff00:") ||
			strings.HasPrefix(ipStr, "ff01:") ||
			strings.HasPrefix(ipStr, "ff02:") ||
			strings.HasPrefix(ipStr, "ff03:") ||
			strings.HasPrefix(ipStr, "ff04:") ||
			strings.HasPrefix(ipStr, "ff05:") ||
			strings.HasPrefix(ipStr, "ff06:") ||
			strings.HasPrefix(ipStr, "ff07:") ||
			strings.HasPrefix(ipStr, "ff08:") {
			return true
		}
	}

	return false
}

// IsLocalHostname reports whether a hostname is a reserved or local name.
func IsLocalHostname(hostname string) bool {
	hostname = strings.ToLower(hostname)
	localNames := []string{
		"localhost",
		"ip6-localhost",
		"ip6-loopback",
		"ip6-localnet",
		"ip6-mcastprefix",
		"ip6-allnodes",
		"ip6-allrouters",
		"ip6-allhosts",
		"broadcasthost", // macOS
	}

	for _, local := range localNames {
		if hostname == local {
			return true
		}
	}

	return false
}

// hasCamelCase reports whether s mixes uppercase and lowercase English letters.
func hasCamelCase(s string) bool {
	hasLower := false
	hasUpper := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' {
			hasLower = true
		} else if ch >= 'A' && ch <= 'Z' {
			hasUpper = true
		}
		if hasLower && hasUpper {
			return true
		}
	}
	return false
}

// IsValid reports whether a string is a valid IP or FQDN, not a username
// or other arbitrary string.
func IsValid(target string) bool {
	if target == "" {
		return false
	}

	if net.ParseIP(target) != nil {
		return true
	}

	if len(target) < 3 {
		return false // too short to be a meaningful hostname
	}

	if strings.Contains(target, ".") {
		labels := strings.Split(target, ".")
		if len(labels) < 2 || len(labels) > 5 {
			return false // reject deep dot notation (usually code properties)
		}

		// Reject names starting with common browser/system globals.
		firstLabelLower := strings.ToLower(labels[0])
		if firstLabelLower == "window" || firstLabelLower == "document" || firstLabelLower == "this" || firstLabelLower == "self" || firstLabelLower == "process" || firstLabelLower == "console" {
			return false
		}

		lastLabel := labels[len(labels)-1]
		lastLabelLower := strings.ToLower(lastLabel)

		if blacklistedTLDExtensions[lastLabelLower] {
			return false
		}

		if len(lastLabel) < 2 || len(lastLabel) > 8 {
			return false
		}

		for i, label := range labels {
			if label == "" {
				return false
			}

			// camelCase strongly indicates a code property, not a hostname.
			if hasCamelCase(label) {
				return false
			}

			for _, ch := range label {
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
					(ch >= '0' && ch <= '9') || ch == '-') {
					return false
				}
			}

			if label[0] == '-' || label[len(label)-1] == '-' {
				return false
			}

			// The TLD must not be all-numeric.
			if i == len(labels)-1 {
				allDigits := true
				for _, ch := range label {
					if ch < '0' || ch > '9' {
						allDigits = false
						break
					}
				}
				if allDigits {
					return false
				}
			}
		}

		return true
	}

	// Single-label hostnames ("webserver", "db-01") are valid but rare in
	// discovery. Accept them only when they look hostname-like.
	hasLetter := false
	for _, ch := range target {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			hasLetter = true
			break
		}
	}

	if !hasLetter {
		return false
	}

	for _, ch := range target {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-') {
			return false
		}
	}

	if target[0] == '-' || target[len(target)-1] == '-' {
		return false
	}

	// Reject likely usernames (short, all lowercase, no digits): admin, root, user.
	if len(target) < 5 {
		hasNumberOrHyphen := false
		for _, ch := range target {
			if (ch >= '0' && ch <= '9') || ch == '-' {
				hasNumberOrHyphen = true
				break
			}
		}
		if !hasNumberOrHyphen {
			return false
		}
	}

	return true
}
