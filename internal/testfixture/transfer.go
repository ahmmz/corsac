package testfixture

import (
	"io"
	"net"
	"strings"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func TransferDialer(t *testing.T, stallSizeCheck bool) (*PipeDialer, string) {
	t.Helper()
	signer, err := ssh.ParsePrivateKey([]byte(PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	dialer := &PipeDialer{Buffered: true, Serve: func(conn net.Conn) {
		server, channels, requests, err := ssh.NewServerConn(conn, config)
		if err != nil {
			return
		}
		defer func() { _ = server.Close() }()
		go ssh.DiscardRequests(requests)
		for pending := range channels {
			channel, requests, err := pending.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = channel.Close() }()
				for request := range requests {
					switch request.Type {
					case "subsystem":
						_ = request.Reply(true, nil)
						go ssh.DiscardRequests(requests)
						server, err := sftp.NewServer(channel)
						if err != nil {
							return
						}
						defer func() { _ = server.Close() }() //nolint:gocritic // This branch returns after serving its channel.
						_ = server.Serve()
						return
					case "exec":
						var command struct{ Text string }
						_ = ssh.Unmarshal(request.Payload, &command)
						_ = request.Reply(true, nil)
						if strings.Contains(command.Text, "du -sk") && stallSizeCheck {
							// Simulate a du process that never exits until its channel closes.
							continue
						}
						status := uint32(1)
						if strings.Contains(command.Text, "du -sk") {
							_, _ = io.WriteString(channel, "4\n")
							status = 0
						}
						_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
						return
					default:
						_ = request.Reply(false, nil)
					}
				}
			}()
		}
	}}
	return dialer, ssh.FingerprintSHA256(signer.PublicKey())
}
