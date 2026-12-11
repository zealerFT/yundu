package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const claudeAPIHost = "api.anthropic.com"

var errClaudeResolver = errors.New("VPN DNS")

func stopRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func claudeFailure(err error) string {
	if errors.Is(err, errClaudeResolver) {
		return "VPN DNS"
	}
	return tokenFailure(err)
}

func checkClaudeResponse(response *http.Response) error {
	if response.StatusCode == http.StatusUnauthorized {
		var reply struct {
			Error struct{ Type string }
		}
		err := json.NewDecoder(io.LimitReader(response.Body, 8192)).Decode(&reply)
		if err == nil && reply.Error.Type == "authentication_error" {
			return nil
		}
		if err != nil && tokenFailure(err) == "TIMEOUT" {
			return err
		}
	}
	return tokenResponseError{status: response.StatusCode}
}

func resolveClaudeAPI(client *http.Client) ([]netip.Addr, error) {
	response, err := client.Get("https://dns.google/resolve?name=" + claudeAPIHost + "&type=A")
	if err != nil {
		return nil, errClaudeResolver
	}
	defer response.Body.Close()
	var result struct {
		Status *int
		Answer []struct {
			Name string
			Type int
			Data string
		}
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 16384)).Decode(&result) != nil || result.Status == nil || *result.Status != 0 {
		return nil, errClaudeResolver
	}
	normalize := func(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }
	aliases := make(map[string]string)
	for _, answer := range result.Answer {
		if answer.Type == 5 {
			aliases[normalize(answer.Name)] = normalize(answer.Data)
		}
	}
	name := claudeAPIHost
	for hops := 0; aliases[name] != ""; hops++ {
		if hops >= 8 {
			return nil, errClaudeResolver
		}
		name = aliases[name]
	}
	var addresses []netip.Addr
	for _, answer := range result.Answer {
		address, err := netip.ParseAddr(answer.Data)
		if err == nil && answer.Type == 1 && normalize(answer.Name) == name && address.Is4() && address.IsGlobalUnicast() && !address.IsPrivate() {
			addresses = append(addresses, address)
		}
	}
	if len(addresses) == 0 {
		return nil, errClaudeResolver
	}
	return addresses, nil
}

func claudeRoutedHTTPS(transport *http.Transport, resolver *http.Client, progress func(string)) error {
	request, err := http.NewRequest(http.MethodGet, "https://"+claudeAPIHost+"/v1/models", nil)
	if err != nil {
		return err
	}
	request.Header.Set("anthropic-version", "2023-06-01")
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: stopRedirect}
	err = traceEndpoint(client, request, progress, checkClaudeResponse)
	if err == nil {
		return nil
	}
	failure := tokenFailure(err)
	if failure != "DNS" && failure != "TIMEOUT DNS" {
		return err
	}
	progress("RETRY " + failure)
	addresses, err := resolveClaudeAPI(resolver)
	if err != nil {
		return err
	}
	progress("VPN DNS OK")
	routed := transport.Clone()
	routed.DialContext = func(ctx context.Context, network, destination string) (net.Conn, error) {
		if destination != claudeAPIHost+":443" {
			return nil, errors.New("unexpected API destination")
		}
		var dialErr error
		for _, address := range addresses {
			var connection net.Conn
			connection, dialErr = transport.DialContext(ctx, network, net.JoinHostPort(address.String(), "443"))
			if dialErr == nil {
				return connection, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, dialErr
	}
	client.Transport = routed
	return traceEndpoint(client, request, progress, checkClaudeResponse)
}
