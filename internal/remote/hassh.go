package remote

import (
	"context"
	"crypto/md5" //nolint:gosec // G501: MD5 is the HASSH digest, not a security use
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/ahmmz/corsac/internal/target"
)

const (
	// sshMsgKexInit is the SSH message type for a key-exchange init packet
	sshMsgKexInit = 20

	// maxKexInitPacket caps the KEXINIT packet size the reader will accept, to
	// bound memory against a hostile or broken server.
	maxKexInitPacket = 64 * 1024
)

// hasshResult holds the algorithm fingerprint of a server and the raw lists it
// was built from.
type hasshResult struct {
	Server            string
	KexAlgos          []string
	CiphersServer     []string
	MACsServer        []string
	CompressionServer []string
}

func grabHASSH(ctx context.Context, dialer Dialer, target target.Endpoint, timeout time.Duration) (hasshResult, error) {
	var result hasshResult

	conn, err := dialContext(ctx, dialer, "tcp", target.HostPort(), timeout)
	if err != nil {
		return result, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return result, err
	}
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancellation()

	// Send the client version line, then read the server version line. RFC 4253
	// lets the server send other lines before its version line, so skip those.
	if _, err := io.WriteString(conn, OpSecSSHClientVersion+"\r\n"); err != nil {
		return result, err
	}
	if err := readServerVersion(conn); err != nil {
		return result, err
	}

	payload, err := readKexInitPayload(conn)
	if err != nil {
		return result, err
	}
	return parseKexInit(payload)
}

// readServerVersion reads lines until it finds the server SSH version line. Any
// line before the version line is a pre-banner line and is skipped.
func readServerVersion(conn net.Conn) error {
	buf := make([]byte, 0, maxBannerLineBytes+2)
	one := make([]byte, 1)
	lines := 0
	for {
		n, err := conn.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				line := strings.TrimRight(string(buf), "\r")
				if strings.HasPrefix(line, "SSH-") {
					return nil
				}
				lines++
				if lines > maxPreBannerLines {
					return errors.New("SSH version line not found within pre-banner limit")
				}
				buf = buf[:0]
			} else {
				buf = append(buf, one[0])
				if len(buf) > maxBannerLineBytes {
					return errors.New("SSH version line exceeds limit")
				}
			}
		}
		if err != nil {
			return err
		}
	}
}

// readKexInitPayload reads one unencrypted binary packet and returns its
// payload. KEXINIT is exchanged before key derivation, so the packet is not
// encrypted: a 4-byte length, a 1-byte padding length, the payload, then
// padding. The reader skips a packet whose payload is not a KEXINIT, for example
// an SSH_MSG_IGNORE.
func readKexInitPayload(conn net.Conn) ([]byte, error) {
	for attempts := 0; attempts < 4; attempts++ {
		var lengthField [4]byte
		if _, err := io.ReadFull(conn, lengthField[:]); err != nil {
			return nil, err
		}
		packetLength := binary.BigEndian.Uint32(lengthField[:])
		if packetLength < 2 || packetLength > maxKexInitPacket {
			return nil, fmt.Errorf("KEXINIT packet length out of range: %d", packetLength)
		}
		packet := make([]byte, packetLength)
		if _, err := io.ReadFull(conn, packet); err != nil {
			return nil, err
		}
		paddingLength := int(packet[0])
		if paddingLength+1 > len(packet) {
			return nil, errors.New("KEXINIT padding length out of range")
		}
		payload := packet[1 : len(packet)-paddingLength]
		if len(payload) > 0 && payload[0] == sshMsgKexInit {
			return payload, nil
		}
		// Not a KEXINIT (e.g. SSH_MSG_IGNORE), so try the next packet.
	}
	return nil, errors.New("no KEXINIT packet from server")
}

// parseKexInit reads the name-lists from a KEXINIT payload and builds the
// hasshServer fingerprint. The payload layout per RFC 4253 is: 1 message-type
// byte, 16 cookie bytes, then ten name-lists in this order: kex, server host
// key, ciphers c2s, ciphers s2c, MACs c2s, MACs s2c, compression c2s,
// compression s2c, languages c2s, languages s2c.
func parseKexInit(payload []byte) (hasshResult, error) {
	var result hasshResult
	rest := payload[1:] // skip the message-type byte
	if len(rest) < 16 {
		return result, errors.New("KEXINIT payload too short for cookie")
	}
	rest = rest[16:]

	names := make([][]string, 0, 10)
	for range 10 {
		list, remainder, err := readNameList(rest)
		if err != nil {
			return result, err
		}
		names = append(names, list)
		rest = remainder
	}

	result.KexAlgos = names[0]
	result.CiphersServer = names[3]
	result.MACsServer = names[5]
	result.CompressionServer = names[7]

	fields := []string{
		strings.Join(result.KexAlgos, ","),
		strings.Join(result.CiphersServer, ","),
		strings.Join(result.MACsServer, ","),
		strings.Join(result.CompressionServer, ","),
	}
	sum := md5.Sum([]byte(strings.Join(fields, ";"))) //nolint:gosec // G401: MD5 is the HASSH digest, not a security use
	result.Server = hex.EncodeToString(sum[:])
	return result, nil
}

// readNameList reads one SSH name-list: a 4-byte length, then that many bytes of
// comma-joined ASCII names. It returns the names and the bytes after the list.
func readNameList(data []byte) (names []string, rest []byte, err error) {
	if len(data) < 4 {
		return nil, nil, errors.New("KEXINIT truncated at name-list length")
	}
	length := int(binary.BigEndian.Uint32(data[:4]))
	data = data[4:]
	if length > len(data) {
		return nil, nil, errors.New("KEXINIT name-list length exceeds payload")
	}
	field := string(data[:length])
	rest = data[length:]
	if field == "" {
		return nil, rest, nil
	}
	return strings.Split(field, ","), rest, nil
}
