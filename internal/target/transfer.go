package target

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ParseTransferEndpoint parses a transfer argument of the form
// [user@]host[:port]:remote-path (host may be an IPv6 literal in brackets) into
// its parts. The returned host is a net.JoinHostPort endpoint, and the port
// defaults to 22. The remote path must not be empty.
func ParseTransferEndpoint(arg string) (user, host, remotePath string, err error) {
	endpointAndPath := arg
	if before, after, found := strings.Cut(arg, "@"); found {
		if before == "" {
			return "", "", "", fmt.Errorf("user must not be empty")
		}
		user = before
		endpointAndPath = after
	}

	if strings.HasPrefix(endpointAndPath, "[") {
		closingBracket := strings.IndexByte(endpointAndPath, ']')
		if closingBracket < 0 {
			return "", "", "", fmt.Errorf("IPv6 host is missing closing bracket")
		}
		hostLiteral := endpointAndPath[1:closingBracket]
		remainder := endpointAndPath[closingBracket+1:]
		if hostLiteral == "" || !strings.HasPrefix(remainder, ":") {
			return "", "", "", fmt.Errorf("format must be [user@][ipv6]:path or [user@][ipv6]:port:path")
		}
		host, remotePath, err = transferEndpointAndPath(hostLiteral, remainder[1:])
	} else {
		hostLiteral, remainder, found := strings.Cut(endpointAndPath, ":")
		if !found || hostLiteral == "" {
			return "", "", "", fmt.Errorf("format must be [user@]host:path")
		}
		if strings.Contains(hostLiteral, ":") {
			return "", "", "", fmt.Errorf("IPv6 hosts must be enclosed in brackets")
		}
		host, remotePath, err = transferEndpointAndPath(hostLiteral, remainder)
	}
	if err != nil {
		return "", "", "", err
	}
	return user, host, remotePath, nil
}

func transferEndpointAndPath(hostLiteral, remainder string) (string, string, error) {
	port := 22
	remotePath := remainder
	if possiblePort, possiblePath, found := strings.Cut(remainder, ":"); found {
		if parsedPort, err := strconv.Atoi(possiblePort); err == nil {
			if parsedPort < 1 || parsedPort > 65535 {
				return "", "", fmt.Errorf("port %d is outside 1-65535", parsedPort)
			}
			port = parsedPort
			remotePath = possiblePath
		}
	}
	if remotePath == "" {
		return "", "", fmt.Errorf("remote path must not be empty")
	}
	return net.JoinHostPort(hostLiteral, strconv.Itoa(port)), remotePath, nil
}
