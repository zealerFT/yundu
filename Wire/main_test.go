package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
)

type tokenTestTransport func(*http.Request) (*http.Response, error)

func (transport tokenTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestGeminiTokenProbe(t *testing.T) {
	for _, result := range []struct {
		status   int
		body     string
		accepted bool
	}{
		{400, `{"error":"unsupported_grant_type"}`, true}, {400, `{"error":"invalid_request"}`, true},
		{400, `{"error":"invalid_client"}`, true}, {401, `{"error":"invalid_client"}`, true}, {401, `{"error":"invalid_request"}`, false},
		{400, `{"error":"something_else"}`, false}, {200, `{"error":"invalid_request"}`, false}, {403, `denied`, false},
	} {
		client := &http.Client{Transport: tokenTestTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "https://oauth2.googleapis.com/token" || req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
				t.Fatal("unexpected OAuth probe request")
			}
			body, err := io.ReadAll(req.Body)
			if err != nil || len(body) != 0 {
				t.Fatal("probe must use an empty form")
			}
			return &http.Response{StatusCode: result.status, Body: io.NopCloser(strings.NewReader(result.body)), Header: make(http.Header)}, nil
		})}
		err := geminiEndpoint(client)
		if (err == nil) != result.accepted {
			t.Fatalf("unexpected probe result: %d %s", result.status, result.body)
		}
		if err != nil && tokenFailure(err) != fmt.Sprintf("HTTP %d", result.status) {
			t.Fatalf("missing HTTP diagnostic: %v", err)
		}
	}
}

func TestTokenTransportDiagnostic(t *testing.T) {
	for _, sample := range []struct {
		cause error
		want  string
	}{
		{&net.DNSError{Err: "lookup failed", Name: "private.test"}, "DNS"},
		{context.DeadlineExceeded, "TIMEOUT CONNECT"},
		{&tls.CertificateVerificationError{Err: errors.New("private certificate")}, "TLS"},
		{errors.New("private proxy address"), "TRANSPORT"},
	} {
		client := &http.Client{Transport: tokenTestTransport(func(*http.Request) (*http.Response, error) { return nil, sample.cause })}
		if got := tokenFailure(geminiEndpoint(client)); got != sample.want {
			t.Fatalf("diagnostic %q, expected %q", got, sample.want)
		}
	}
}

func TestTokenProbeProgress(t *testing.T) {
	client := &http.Client{Transport: tokenTestTransport(func(req *http.Request) (*http.Response, error) {
		trace := httptrace.ContextClientTrace(req.Context())
		trace.DNSStart(httptrace.DNSStartInfo{Host: "sensitive.test"})
		trace.DNSDone(httptrace.DNSDoneInfo{})
		trace.ConnectStart("tcp", "sensitive.test:443")
		trace.ConnectDone("tcp", "sensitive.test:443", nil)
		trace.TLSHandshakeStart()
		trace.TLSHandshakeDone(tls.ConnectionState{}, nil)
		trace.WroteRequest(httptrace.WroteRequestInfo{})
		trace.GotFirstResponseByte()
		return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader(`{"error":"invalid_request","extra":"sensitive"}`)), Header: make(http.Header)}, nil
	})}
	var stages []string
	err := traceGeminiEndpoint(client, func(step string) { stages = append(stages, step) })
	if err != nil || strings.Join(stages, "|") != "DNS START|DNS OK|TCP START|TCP OK|TLS START|TLS OK|REQUEST SENT|RESPONSE START|HTTP 400" {
		t.Fatalf("probe stages: %v, err: %v", stages, err)
	}
}

func attach(t *testing.T, gate *gateway) (net.Conn, *bufio.Reader) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if !gate.admit(server) {
		t.Fatal("active gateway refused local client")
	}
	go gate.serve(server)
	return client, bufio.NewReader(client)
}

func TestRawChallengeRequiresTunnel(t *testing.T) {
	gate := &gateway{witness: "192.0.2.1:24321", secret: strings.Repeat("f", 60), clients: make(map[net.Conn]struct{})}
	client, reader := attach(t, gate)
	fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", gate.witness, gate.witness)
	status, _ := reader.ReadString('\n')
	if !strings.Contains(status, "200") {
		t.Fatalf("status %q", status)
	}
	reader.ReadString('\n')
	fmt.Fprint(client, "CHECK\n")
	answer, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(answer) != gate.secret {
		t.Fatalf("challenge: %v", err)
	}
}

func TestForwardPreservesBytesAndPauseClosesTunnel(t *testing.T) {
	server, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	gate := &gateway{upstream: server.Addr().String(), clients: make(map[net.Conn]struct{})}
	defer gate.pause(true)
	received := make(chan string, 1)
	message := "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test\r\n\r\n"
	go func() {
		peer, err := server.Accept()
		if err != nil {
			return
		}
		defer peer.Close()
		peer.SetDeadline(time.Now().Add(2 * time.Second))
		data := make([]byte, len(message))
		io.ReadFull(peer, data)
		received <- string(data)
		io.WriteString(peer, "HTTP/1.1 200 OK\r\n")
		io.Copy(io.Discard, peer)
	}()
	client, reader := attach(t, gate)
	fmt.Fprint(client, message)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "200 OK") || <-received != message {
		t.Fatalf("round trip: %q %v", line, err)
	}
	gate.pause(true)
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("existing tunnel survived pause")
	}
	clientTwo, serverTwo := net.Pipe()
	defer clientTwo.Close()
	defer serverTwo.Close()
	if gate.admit(serverTwo) {
		t.Fatal("new connection admitted while paused")
	}
}

func TestOfflineUpstreamClosesWithoutDirectFallback(t *testing.T) {
	gate := &gateway{upstream: "127.0.0.1:0", clients: make(map[net.Conn]struct{})}
	client, reader := attach(t, gate)
	fmt.Fprint(client, "CONNECT example.test:443 HTTP/1.1\r\n\r\n")
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "502") {
		t.Fatalf("status %q: %v", line, err)
	}
}
