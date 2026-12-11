package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestClaudeRoutedHTTPS(t *testing.T) {
	const auth = `{"error":{"type":"authentication_error"}}`
	const dns = `{"Status":0,"Answer":[{"name":"other.invalid.","type":1,"data":"192.0.2.99"},{"name":"api.anthropic.com.","type":5,"data":"alias.test."},{"name":"alias.test.","type":1,"data":"192.0.2.12"}]}`
	for _, sample := range []struct {
		name, body, dns, want string
		status                int
		lookupFails           bool
	}{
		{"native", auth, "", "", 401, false},
		{"vpn DNS retry", auth, dns, "", 401, true},
		{"blocked", "forbidden", "", "HTTP 403", 403, false},
		{"portal", "success", "", "HTTP 200", 200, false},
		{"unrelated 401", `{"error":{"type":"other"}}`, "", "HTTP 401", 401, false},
		{"VPN resolver failed", auth, `{"Status":2}`, "VPN DNS", 401, true},
		{"private address", auth, `{"Status":0,"Answer":[{"name":"api.anthropic.com.","type":1,"data":"127.0.0.1"}]}`, "VPN DNS", 401, true},
		{"DNS alias loop", auth, `{"Status":0,"Answer":[{"name":"api.anthropic.com.","type":5,"data":"api.anthropic.com."}]}`, "VPN DNS", 401, true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			serverTLS, clientTLS := geminiTestTLS(t, claudeAPIHost)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.TLS.ServerName != claudeAPIHost || request.Host != claudeAPIHost || request.Method != "GET" || request.URL.String() != "/v1/models" || request.Header.Get("anthropic-version") != "2023-06-01" || request.Header.Get("X-Api-Key") != "" || request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
					t.Error("incorrect TLS host or anonymous request")
				}
				writer.WriteHeader(sample.status)
				io.WriteString(writer, sample.body)
			}))
			server.TLS = serverTLS
			server.StartTLS()
			defer server.Close()
			transport := &http.Transport{TLSClientConfig: clientTLS, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, destination string) (net.Conn, error) {
				switch destination {
				case claudeAPIHost + ":443":
					if sample.lookupFails {
						return nil, &net.DNSError{Err: "fixture timeout", IsTimeout: true}
					}
				case "192.0.2.12:443":
					if !sample.lookupFails {
						t.Error("unexpected resolver retry")
					}
				default:
					t.Errorf("unexpected destination %q", destination)
					return nil, io.ErrUnexpectedEOF
				}
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}}
			dnsCalls := 0
			resolver := &http.Client{Transport: tokenTestTransport(func(request *http.Request) (*http.Response, error) {
				dnsCalls++
				if request.URL.Host != "dns.google" || request.URL.Path != "/resolve" || request.URL.Query().Get("name") != claudeAPIHost {
					t.Error("unexpected resolver request")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(sample.dns)), Header: make(http.Header)}, nil
			})}
			var steps []string
			err := claudeRoutedHTTPS(transport, resolver, func(step string) { steps = append(steps, step) })
			if (err != nil) != (sample.want != "") || err != nil && claudeFailure(err) != sample.want {
				t.Fatalf("got %v, wanted %q", err, sample.want)
			}
			if (dnsCalls == 1) != sample.lookupFails || slices.Contains(steps, "RETRY TIMEOUT DNS") != sample.lookupFails || err == nil && !slices.Contains(steps, "HTTP 401") {
				t.Fatalf("unexpected steps %v; resolver calls %d", steps, dnsCalls)
			}
		})
	}
}

func TestClaudeTLSFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("received a request after certificate verification failed")
	}))
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, destination string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	resolver := &http.Client{Transport: tokenTestTransport(func(*http.Request) (*http.Response, error) {
		t.Error("certificate errors must not trigger DNS retry")
		return nil, io.ErrUnexpectedEOF
	})}
	err := claudeRoutedHTTPS(transport, resolver, func(string) {})
	if claudeFailure(err) != "TLS" {
		t.Fatalf("expected TLS certificate failure, got %v", err)
	}
}
