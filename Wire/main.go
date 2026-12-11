package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const witnessIP = "192.0.2.1"

type gateway struct {
	upstream   string
	socks      string
	gemini     bool
	socksFirst bool
	dnsClient  *http.Client
	dnsEvent   func(string)
	witness    string
	secret     string
	mu         sync.Mutex
	paused     bool
	clients    map[net.Conn]struct{}
}

func (gate *gateway) admit(connection net.Conn) bool {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if gate.paused || len(gate.clients) >= 1024 {
		return false
	}
	gate.clients[connection] = struct{}{}
	return true
}

func (gate *gateway) pause(paused bool) {
	gate.mu.Lock()
	defer gate.mu.Unlock()
	gate.paused = paused
	if paused {
		for connection := range gate.clients {
			connection.Close()
		}
	}
}

func (gate *gateway) release(connection net.Conn) {
	gate.mu.Lock()
	delete(gate.clients, connection)
	gate.mu.Unlock()
	connection.Close()
}

func (gate *gateway) serve(client net.Conn) {
	defer gate.release(client)
	client.SetDeadline(time.Now().Add(15 * time.Second))
	reader := bufio.NewReaderSize(client, 16384)
	prefix, err := reader.Peek(1)
	if err != nil {
		return
	}
	if prefix[0] == 5 {
		gate.serveUDP(client, reader)
		return
	}
	first, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(string(first))
	if gate.gemini && len(fields) == 3 && fields[0] == "CONNECT" {
		_, destPort, splitErr := net.SplitHostPort(fields[1])
		if splitErr == nil && destPort == "53" {
			if consumeTunnelHeaders(reader) == nil {
				if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
					gate.serveGeminiDNSTCP(client, reader, false)
				}
			}
			return
		}
		if address := numericHTTPS(fields[1]); address != "" {
			gate.serveGeminiTLS(client, reader, address, "")
			return
		}
		host, port, err := net.SplitHostPort(fields[1])
		if name := googleTLSName(host); err == nil && port == "443" && name != "" {
			gate.serveGeminiTLS(client, reader, net.JoinHostPort(name, port), name)
			return
		}
	}
	if len(fields) == 3 && fields[0] == "CONNECT" && fields[1] == gate.witness {
		for size := len(first); size < 16384; {
			line, err := reader.ReadSlice('\n')
			if err != nil {
				return
			}
			size += len(line)
			if string(line) == "\r\n" {
				if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
					request, err := reader.ReadSlice('\n')
					if err == nil {
						switch string(request) {
						case "CHECK\n":
							fmt.Fprintln(client, gate.secret)
						case "DNS\n":
							if gate.gemini {
								fmt.Fprintln(client, gate.secret)
								gate.serveGeminiDNSTCP(client, reader, true)
							}
						}
					}
				}
				return
			}
		}
		return
	}
	if gate.upstream == "" {
		gate.serveViaSOCKS(client, first, reader)
		return
	}
	upstream, err := net.DialTimeout("tcp4", gate.upstream, 3*time.Second)
	if err != nil {
		io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if !gate.admit(upstream) {
		upstream.Close()
		return
	}
	defer gate.release(upstream)
	if _, err = upstream.Write(first); err != nil {
		return
	}
	relayStream(client, upstream, reader, upstream)
}

func relayStream(client, upstream net.Conn, fromClient, fromUpstream io.Reader) {
	client.SetDeadline(time.Time{})
	finished := make(chan struct{})
	go func() {
		io.Copy(upstream, fromClient)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		close(finished)
	}()
	io.Copy(client, fromUpstream)
	if tcp, ok := client.(*net.TCPConn); ok {
		tcp.CloseWrite()
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	<-finished
}

func localEndpoint(value string) (string, error) {
	if value == "0" {
		return "", nil
	}
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port == 0 {
		return "", errors.New("invalid local proxy port")
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), nil
}

func runGateway(httpPort, socksPort string, gemini bool) error {
	httpEndpoint, err := localEndpoint(httpPort)
	if err != nil {
		return err
	}
	socksEndpoint, err := localEndpoint(socksPort)
	if err != nil {
		return err
	}
	if httpEndpoint == "" && socksEndpoint == "" {
		return errors.New("a local proxy port is required")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	witnessPort := 20000 + (int(random[0])*256+int(random[1]))%30000
	gate := &gateway{upstream: httpEndpoint, socks: socksEndpoint, gemini: gemini, witness: net.JoinHostPort(witnessIP, strconv.Itoa(witnessPort)), secret: hex.EncodeToString(random[2:]), clients: make(map[net.Conn]struct{})}
	if gemini {
		gate.dnsClient = gate.newGeminiDNSClient()
		gate.dnsEvent = func(event string) { fmt.Println("GEMINI DNS", event) }
	}
	defer gate.pause(true)
	fmt.Printf("READY %d %d %s\n", listener.Addr().(*net.TCPAddr).Port, witnessPort, gate.secret)
	go func() {
		input := bufio.NewScanner(os.Stdin)
		for input.Scan() {
			switch input.Text() {
			case "PAUSE":
				gate.pause(true)
			case "RESUME":
				gate.pause(false)
			case "GEMINI SOCKS":
				if gate.selectGeminiSOCKS() {
					fmt.Println("GEMINI SOCKS READY")
				}
			}
		}
		listener.Close()
	}()
	for {
		client, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		if gate.admit(client) {
			go gate.serve(client)
		} else {
			client.Close()
		}
	}
}

func probe(network, port string) error {
	number, err := strconv.Atoi(port)
	if err != nil || number < 20000 || number >= 50000 {
		return errors.New("invalid challenge port")
	}
	secret, err := io.ReadAll(io.LimitReader(os.Stdin, 128))
	if err != nil || len(strings.TrimSpace(string(secret))) != 60 {
		return errors.New("missing challenge")
	}
	connection, err := net.DialTimeout(network, net.JoinHostPort(witnessIP, port), 3*time.Second)
	if err != nil {
		return err
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(connection, "CHECK\n"); err != nil {
		return err
	}
	answer, err := bufio.NewReaderSize(connection, 128).ReadSlice('\n')
	if err != nil || strings.TrimSpace(string(answer)) != strings.TrimSpace(string(secret)) {
		return errors.New("route challenge failed")
	}
	return nil
}

type tokenResponseError struct{ status int }
type tokenTimeout struct{ phase string }

func (result tokenTimeout) Error() string { return "TIMEOUT " + result.phase }

func (result tokenResponseError) Error() string { return fmt.Sprintf("HTTP %d", result.status) }

func tokenFailure(err error) string {
	var response tokenResponseError
	var timeout tokenTimeout
	var lookup *net.DNSError
	var certificate *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var network net.Error
	switch {
	case errors.As(err, &timeout):
		return timeout.Error()
	case errors.As(err, &response):
		return response.Error()
	case errors.As(err, &lookup):
		if lookup.Timeout() {
			return "TIMEOUT DNS"
		}
		return "DNS"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &network) && network.Timeout()):
		return "TIMEOUT"
	case errors.As(err, &certificate), errors.As(err, &record):
		return "TLS"
	default:
		return "TRANSPORT"
	}
}

func geminiEndpoint(client *http.Client) error {
	return traceGeminiEndpoint(client, nil)
}

func traceGeminiEndpoint(client *http.Client, progress func(string)) error {
	request, err := http.NewRequest(http.MethodPost, "https://oauth2.googleapis.com/token", strings.NewReader(""))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return traceEndpoint(client, request, progress, checkGeminiResponse)
}

func traceEndpoint(client *http.Client, request *http.Request, progress func(string), check func(*http.Response) error) error {
	var phaseMu sync.Mutex
	phase := "CONNECT"
	note := func(step string) {
		if progress != nil {
			progress(step)
		}
	}
	setPhase := func(value string) {
		phaseMu.Lock()
		phase = value
		phaseMu.Unlock()
	}
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { setPhase("DNS"); note("DNS START") },
		DNSDone: func(info httptrace.DNSDoneInfo) {
			if info.Err == nil {
				note("DNS OK")
			}
		},
		ConnectStart: func(string, string) { setPhase("CONNECT"); note("TCP START") },
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				note("TCP OK")
			}
		},
		TLSHandshakeStart: func() { setPhase("TLS"); note("TLS START") },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				note("TLS OK")
			}
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			setPhase("RESPONSE")
			if info.Err == nil {
				note("REQUEST SENT")
			}
		},
		GotFirstResponseByte: func() { note("RESPONSE START") },
	}
	response, err := client.Do(request.WithContext(httptrace.WithClientTrace(request.Context(), trace)))
	if err != nil {
		if tokenFailure(err) == "TIMEOUT" {
			phaseMu.Lock()
			defer phaseMu.Unlock()
			return tokenTimeout{phase}
		}
		return err
	}
	defer response.Body.Close()
	if progress != nil {
		note(fmt.Sprintf("HTTP %d", response.StatusCode))
	}
	err = check(response)
	if err != nil && tokenFailure(err) == "TIMEOUT" {
		return tokenTimeout{"RESPONSE"}
	}
	return err
}

func checkGeminiResponse(response *http.Response) error {
	var reply struct {
		Error string `json:"error"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&reply)
	if decodeErr != nil && tokenFailure(decodeErr) == "TIMEOUT" {
		return decodeErr
	}
	if decodeErr == nil {
		switch response.StatusCode {
		case http.StatusBadRequest:
			if reply.Error == "unsupported_grant_type" || reply.Error == "invalid_request" || reply.Error == "invalid_client" {
				return nil
			}
		case http.StatusUnauthorized:
			if reply.Error == "invalid_client" {
				return nil
			}
		}
	}
	return tokenResponseError{status: response.StatusCode}
}

func main() {
	var err error
	switch {
	case len(os.Args) == 4 && (os.Args[1] == "serve" || os.Args[1] == "serve-gemini"):
		err = runGateway(os.Args[2], os.Args[3], os.Args[1] == "serve-gemini")
	case len(os.Args) == 3 && os.Args[1] == "serve":
		socksPort := "0"
		switch os.Args[2] {
		case "11888":
			socksPort = "11886"
		case "10888":
			socksPort = "10886"
		}
		err = runGateway(os.Args[2], socksPort, false)
	case len(os.Args) == 3 && os.Args[1] == "probe":
		err = probe("tcp4", os.Args[2])
	case len(os.Args) == 3 && os.Args[1] == "probe-udp":
		err = probe("udp4", os.Args[2])
	case len(os.Args) == 3 && os.Args[1] == "udp-check":
		err = checkUDP(os.Args[2])
	case (len(os.Args) == 3 && os.Args[1] == "gemini-routed-endpoint-trace") || ((len(os.Args) == 2 || len(os.Args) == 3) && (os.Args[1] == "gemini-endpoint" || os.Args[1] == "gemini-endpoint-trace")):
		transport := &http.Transport{DisableKeepAlives: true}
		if os.Args[1] == "gemini-routed-endpoint-trace" {
			resolver, setupErr := tokenResolver(os.Args[2], os.Stdin, (&net.Dialer{}).DialContext)
			if setupErr != nil {
				fmt.Println("DNS PATH")
				os.Exit(1)
			}
			transport.DialContext = (&net.Dialer{Resolver: resolver}).DialContext
		} else if len(os.Args) == 3 {
			endpoint, portErr := localEndpoint(os.Args[2])
			if portErr != nil || endpoint == "" {
				err = errors.New("invalid local proxy port")
				break
			}
			transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: endpoint})
		}
		timeout := 15 * time.Second
		if transport.Proxy != nil {
			timeout = 8 * time.Second
		}
		client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if os.Args[1] != "gemini-endpoint" {
			err = traceGeminiEndpoint(client, func(step string) { fmt.Println("PROGRESS", step) })
		} else {
			err = geminiEndpoint(client)
		}
		if err != nil {
			fmt.Println(tokenFailure(err))
			os.Exit(1)
		}
	case len(os.Args) == 3 && os.Args[1] == "claude-routed-https":
		endpoint, portErr := localEndpoint(os.Args[2])
		if portErr != nil || endpoint == "" {
			fmt.Println("TRANSPORT")
			os.Exit(1)
		}
		resolverTransport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: endpoint}), DisableKeepAlives: true}
		resolver := &http.Client{Transport: resolverTransport, Timeout: 6 * time.Second, CheckRedirect: stopRedirect}
		transport := &http.Transport{DisableKeepAlives: true, DialContext: (&net.Dialer{}).DialContext}
		err = claudeRoutedHTTPS(transport, resolver, func(step string) { fmt.Println("PROGRESS", step) })
		if err != nil {
			fmt.Println(claudeFailure(err))
			os.Exit(1)
		}
	case len(os.Args) == 2 && os.Args[1] == "https":
		transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
		client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		for _, endpoint := range []struct {
			url    string
			status int
		}{{"https://www.gstatic.com/generate_204", 204}, {"https://www.apple.com/library/test/success.html", 200}} {
			var response *http.Response
			response, err = client.Get(endpoint.url)
			if err == nil {
				response.Body.Close()
				if response.StatusCode == endpoint.status {
					break
				}
				err = fmt.Errorf("unexpected HTTPS status %d", response.StatusCode)
			}
		}
	default:
		err = errors.New("expected serve or probe")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
