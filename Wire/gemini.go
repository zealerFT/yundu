package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func numericHTTPS(authority string) string {
	host, found := strings.CutSuffix(authority, ":443")
	if !found {
		return ""
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	address, err := netip.ParseAddr(host)
	if err != nil || address.Zone() != "" || !address.Unmap().IsGlobalUnicast() {
		return ""
	}
	return net.JoinHostPort(address.String(), "443")
}

func googleTLSName(serverName string) string {
	host := strings.TrimSuffix(strings.ToLower(serverName), ".")
	if len(host) > 253 || !(host == "accounts.google.com" || host == "gemini.google.com" || strings.HasSuffix(host, ".googleapis.com")) {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return ""
			}
		}
	}
	return host
}

type helloReader struct {
	net.Conn
	source io.Reader
}

func (view helloReader) Read(data []byte) (int, error) { return view.source.Read(data) }
func (view helloReader) Write([]byte) (int, error)     { return 0, io.ErrClosedPipe }

func readTunnelHello(client net.Conn, reader *bufio.Reader) (string, io.Reader) {
	defer client.SetReadDeadline(time.Time{})
	client.SetReadDeadline(time.Now().Add(time.Second))
	first, err := reader.Peek(1)
	if err != nil || first[0] != 22 {
		return "", reader
	}
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	var saved bytes.Buffer
	var host string
	view := helloReader{client, io.TeeReader(io.LimitReader(reader, 96<<10), &saved)}
	parser := tls.Server(view, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		host = googleTLSName(hello.ServerName)
		return nil, io.EOF
	}})
	_ = parser.Handshake()
	return host, io.MultiReader(&saved, reader)
}

func consumeTunnelHeaders(reader *bufio.Reader) error {
	for total := 0; total < 64<<10; {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return err
		}
		if bytes.Equal(line, []byte("\r\n")) {
			return nil
		}
		total += len(line)
	}
	return errors.New("proxy headers too large")
}

func connectHTTP(peer net.Conn, destination string) (io.Reader, error) {
	if _, err := fmt.Fprintf(peer, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", destination, destination); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(peer)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(line))
	if len(fields) < 2 || (fields[0] != "HTTP/1.1" && fields[0] != "HTTP/1.0") {
		return nil, errors.New("invalid CONNECT response")
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil || status < 200 || status >= 300 {
		return nil, errors.New("proxy rejected CONNECT")
	}
	return reader, consumeTunnelHeaders(reader)
}

func (gate *gateway) openTunnel(destination string, socks bool) (net.Conn, io.Reader, error) {
	endpoint := gate.upstream
	if socks {
		endpoint = gate.socks
	}
	peer, err := net.DialTimeout("tcp4", endpoint, 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	if !gate.admit(peer) {
		peer.Close()
		return nil, nil, errors.New("relay paused")
	}
	peer.SetDeadline(time.Now().Add(4 * time.Second))
	var reader io.Reader = peer
	if socks {
		err = connectSOCKS(peer, destination)
	} else {
		reader, err = connectHTTP(peer, destination)
	}
	if err != nil {
		gate.release(peer)
		return nil, nil, err
	}
	peer.SetDeadline(time.Time{})
	return peer, reader, nil
}

func (gate *gateway) selectGeminiSOCKS() bool {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if !gate.gemini || gate.socks == "" || gate.paused {
		return false
	}
	gate.socksFirst = true
	return true
}

func (gate *gateway) serveGeminiTLS(client net.Conn, reader *bufio.Reader, destination, host string) {
	if consumeTunnelHeaders(reader) != nil {
		return
	}
	const established = "HTTP/1.1 200 Connection Established\r\n\r\n"
	var fromClient io.Reader = reader
	numeric := host == ""
	if numeric {
		if _, err := io.WriteString(client, established); err != nil {
			return
		}
		host, fromClient = readTunnelHello(client, reader)
		if host != "" {
			destination = net.JoinHostPort(host, "443")
		}
	}
	gate.mu.Lock()
	useSOCKS := gate.upstream == "" || (host != "" && gate.socksFirst)
	gate.mu.Unlock()
	peer, fromUpstream, err := gate.openTunnel(destination, useSOCKS)
	if err != nil && !useSOCKS && host != "" && gate.socks != "" {
		peer, fromUpstream, err = gate.openTunnel(destination, true)
	}
	if err != nil {
		if !numeric {
			io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}
	defer gate.release(peer)
	if !numeric {
		if _, err := io.WriteString(client, established); err != nil {
			return
		}
	}
	relayStream(client, peer, fromClient, fromUpstream)
}
