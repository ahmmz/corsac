package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/ahmmz/corsac/internal/remote"
)

type NetworkTarget struct {
	Target string
	Source string // discovery method
	CIDR   string // associated CIDR, for IPs found via network interfaces
}

func localNetworkInterfaces() ([]NetworkTarget, error) {
	var results []NetworkTarget

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("failed to get network interfaces: %w", err)
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}

			if ipNet.IP.To4() == nil {
				continue
			}

			cidr := ipNet.String()
			results = append(results, NetworkTarget{
				Target: cidr,
				Source: fmt.Sprintf("interface:%s", iface.Name),
				CIDR:   cidr,
			})
		}
	}

	return results, nil
}

// readFile reads a file locally, or remotely via the dialer when one is set.
func readFile(ctx context.Context, dialer remote.Dialer, path string) ([]byte, error) {
	if dialer != nil {
		const missingMarker = "CORSAC_OPTIONAL_FILE_NOT_FOUND"
		quotedPath := remote.ShellQuote(path)
		command := "if [ ! -e " + quotedPath + " ]; then printf '" + missingMarker + "'; exit 44; fi; cat -- " + quotedPath
		out, err := dialer.Exec(ctx, command)
		if err != nil {
			if strings.Contains(string(out), missingMarker) {
				return nil, fmt.Errorf("read %s: %w", path, os.ErrNotExist)
			}
			return nil, err
		}
		return out, nil
	}
	return os.ReadFile(path) //nolint:gosec // Callers use fixed local network-state paths.
}

// arpNeighbors discovers neighboring IPs from the Linux ARP cache.
func arpNeighbors(ctx context.Context, dialer remote.Dialer) ([]NetworkTarget, error) {
	var results []NetworkTarget

	data, err := readFile(ctx, dialer, "/proc/net/arp")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, err
	}
	if len(data) == 0 {
		return results, nil
	}

	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}

		ip := fields[0]
		if net.ParseIP(ip) != nil {
			results = append(results, NetworkTarget{
				Target: ip,
				Source: "arp-cache",
			})
		}
	}

	return results, nil
}

// defaultGateway finds the default gateway IP from the Linux routing table.
func defaultGateway(ctx context.Context, dialer remote.Dialer) ([]NetworkTarget, error) {
	var results []NetworkTarget

	data, err := readFile(ctx, dialer, "/proc/net/route")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return results, nil
		}
		return results, err
	}
	if len(data) == 0 {
		return results, nil
	}

	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}

		// Default route: destination 00000000, gateway in fields[2] as
		// little-endian hex.
		if fields[1] == "00000000" {
			gatewayHex := fields[2]
			if len(gatewayHex) == 8 {
				var octets [4]byte
				for j := 0; j < 4; j++ {
					val, _ := strconv.ParseUint(gatewayHex[j*2:j*2+2], 16, 8)
					octets[3-j] = byte(val)
				}
				ip := fmt.Sprintf("%d.%d.%d.%d", octets[0], octets[1], octets[2], octets[3])
				results = append(results, NetworkTarget{
					Target: ip,
					Source: "default-gateway",
				})
			}
		}
	}

	return results, nil
}

// activeConnections identifies remote IPs from current network connections.
func activeConnections(ctx context.Context, dialer remote.Dialer) ([]NetworkTarget, error) {
	var results []NetworkTarget
	seen := make(map[string]bool)

	files := []struct {
		path   string
		source string
	}{
		{"/proc/net/tcp", "active-connection:tcp4"},
		{"/proc/net/tcp6", "active-connection:tcp6"},
	}

	for _, f := range files {
		data, err := readFile(ctx, dialer, f.path)
		if err != nil || len(data) == 0 {
			continue
		}

		lines := strings.Split(string(data), "\n")
		for i, line := range lines {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}

			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}

			// Remote address (hex IP:PORT) in fields[2], local in fields[1].
			remAddrParts := strings.Split(fields[2], ":")
			if len(remAddrParts) != 2 {
				continue
			}

			localAddrParts := strings.Split(fields[1], ":")
			if len(localAddrParts) != 2 {
				continue
			}

			hexIP := remAddrParts[0]
			hexPort := remAddrParts[1]

			// Ports of interest (hex):
			// 0016=22(SSH), 0019=25(SMTP), 024B=587(SMTP), 01D1=465(SMTPS),
			// 008F=143(IMAP), 03E1=993(IMAPS), 006E=110(POP3), 03E3=995(POP3S),
			// 04A6=1194(OpenVPN), 1389=5001(Iperf/VPN test), 14EB=5355(LLMNR),
			// 0D3D=3389(RDP), 0CE9=3305(XRDP), 170C=5900(VNC), 170D=5901(VNC)
			isSSH := hexPort == "0016" || localAddrParts[1] == "0016"
			isMailClient := false // Connecting OUT to a mail server
			isMailServer := false // Acting AS a mail server
			isVPN := false
			isRDP := false
			isVNC := false

			switch hexPort {
			case "0019", "024B", "01D1", "008F", "03E1", "006E", "03E3":
				isMailClient = true
			case "04A6", "1389", "14EB":
				isVPN = true
			case "0D3D", "0CE9":
				isRDP = true
			case "170C", "170D":
				isVNC = true
			}
			switch localAddrParts[1] {
			case "0019", "024B", "01D1", "008F", "03E1", "006E", "03E3":
				isMailServer = true
			case "04A6", "1389", "14EB":
				isVPN = true
			case "0D3D", "0CE9":
				isRDP = true
			case "170C", "170D":
				isVNC = true
			}

			if !isSSH && !isMailClient && !isMailServer && !isVPN && !isRDP && !isVNC {
				continue
			}

			// The remote address is the other machine (client or server),
			// regardless of who initiated the connection.
			ip := parseHexIP(hexIP)
			if ip == "" || ip == "0.0.0.0" || ip == "::" || strings.HasPrefix(ip, "127.") || ip == "::1" {
				continue
			}

			parsedIP := net.ParseIP(ip)
			if parsedIP == nil {
				continue
			}

			// As a mail client (isMailClient), limit to private or internal IPs so we
			// do not enumerate public providers (Google, Outlook). As the mail server
			// (isMailServer), keep public IPs: in passive recon they are direct
			// clients connecting to the assessed host.
			if isMailClient && !isMailServer && !isSSH {
				if !parsedIP.IsPrivate() && !parsedIP.IsLoopback() && !parsedIP.IsLinkLocalUnicast() {
					continue
				}
			}

			if !seen[ip] {
				seen[ip] = true
				results = append(results, NetworkTarget{
					Target: ip,
					Source: f.source,
				})
			}
		}
	}

	return results, nil
}

// parseHexIP parses little-endian hex IP strings from /proc/net/tcp.
func parseHexIP(hexStr string) string {
	if len(hexStr) == 8 {
		// IPv4: 4 bytes, little-endian
		var octets [4]byte
		for i := 0; i < 4; i++ {
			val, err := strconv.ParseUint(hexStr[i*2:i*2+2], 16, 8)
			if err != nil {
				return ""
			}
			octets[3-i] = byte(val)
		}
		return net.IP(octets[:]).String()
	} else if len(hexStr) == 32 {
		// IPv6: 16 bytes, groups of 4 bytes are little-endian
		ip := make(net.IP, 16)
		for i := 0; i < 4; i++ {
			chunk := hexStr[i*8 : (i+1)*8]
			for j := 0; j < 4; j++ {
				val, err := strconv.ParseUint(chunk[j*2:j*2+2], 16, 8)
				if err != nil {
					return ""
				}
				ip[i*4+(3-j)] = byte(val)
			}
		}
		return ip.String()
	}
	return ""
}

func userHomeDirs() []string {
	var homeDirs []string

	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return homeDirs
	}

	lines := strings.SplitSeq(string(data), "\n")
	for line := range lines {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		fields := strings.Split(line, ":")
		if len(fields) < 6 {
			continue
		}

		homeDir := fields[5]
		if homeDir == "" || homeDir == "/dev/null" || !strings.HasPrefix(homeDir, "/") {
			continue
		}

		if info, err := os.Stat(homeDir); err == nil && info.IsDir() {
			homeDirs = append(homeDirs, homeDir)
		}
	}

	return homeDirs
}
