package adapter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/detector"
	"github.com/kniajevich/tapwall/internal/firewall"
)

const maxProxyBodyBytes = 16 * 1024 * 1024

type ProxyConfig struct {
	ListenAddr string
	Upstream   string
}

type ProxyServer struct {
	srv      *http.Server
	ln       net.Listener
	upstream *url.URL
	client   *http.Client
	pipeline *Pipeline
}

func StartProxy(ctx context.Context, cfg ProxyConfig, p *Pipeline) (*ProxyServer, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8787"
	}
	u, err := url.Parse(cfg.Upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", cfg.Upstream)
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %q: %w", cfg.ListenAddr, err)
	}

	ps := &ProxyServer{
		ln:       ln,
		upstream: u,
		client:   &http.Client{Timeout: 60 * time.Second},
		pipeline: p,
	}
	ps.srv = &http.Server{
		Handler: ps,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ps.srv.Shutdown(shutCtx)
	}()

	go func() {
		err := ps.srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && p != nil && p.WarnOut != nil {
			_, _ = fmt.Fprintf(p.WarnOut, "[tapwall] proxy error: %v\n", err)
		}
	}()

	return ps, nil
}

func (ps *ProxyServer) Addr() string {
	return ps.ln.Addr().String()
}

func (ps *ProxyServer) BaseURL() string {
	return "http://" + ps.ln.Addr().String()
}

func (ps *ProxyServer) Close() error {
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return ps.srv.Shutdown(shutCtx)
}

func (ps *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxProxyBodyBytes))
	if err != nil {
		http.Error(w, "tapwall: failed reading request body", http.StatusBadRequest)
		return
	}

	rawReq := formatRawRequest(r, reqBody)
	reqMeta, _ := json.Marshal(struct {
		HTTPMethod string `json:"http_method"`
		HTTPPath   string `json:"http_path"`
		HTTPQuery  string `json:"http_query,omitempty"`
	}{
		HTTPMethod: r.Method,
		HTTPPath:   r.URL.Path,
		HTTPQuery:  r.URL.RawQuery,
	})

	reqRes, err := ps.pipeline.ProcessFrame(cassette.SourceHTTPClient, cassette.OpHTTPReq, 0, detector.FormatHTTP, reqMeta, rawReq, nil)
	if err != nil {
		http.Error(w, "tapwall: cassette write failure", http.StatusInternalServerError)
		return
	}
	if reqRes.Blocked {
		status := http.StatusForbidden
		for _, f := range reqRes.Decision.Findings {
			if f.Rule == firewall.RuleLoop {
				status = http.StatusTooManyRequests
				break
			}
		}
		writeJSONError(w, status, "blocked by tapwall firewall", reqRes.Decision.Findings)
		return
	}

	targetURL := *ps.upstream
	targetURL.Path = singleJoiningSlash(ps.upstream.Path, r.URL.Path)
	targetURL.RawQuery = r.URL.RawQuery

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(reqBody))
	if err != nil {
		http.Error(w, "tapwall: invalid upstream request", http.StatusBadGateway)
		return
	}
	copyProxyHeaders(outReq.Header, r.Header)
	outReq.Header.Del("Accept-Encoding")
	outReq.Host = ps.upstream.Host

	resp, err := ps.client.Do(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("tapwall: upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respMeta, _ := json.Marshal(struct {
		HTTPMethod string `json:"http_method"`
		HTTPPath   string `json:"http_path"`
		HTTPStatus int    `json:"http_status"`
	}{
		HTTPMethod: r.Method,
		HTTPPath:   r.URL.Path,
		HTTPStatus: resp.StatusCode,
	})

	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		ps.handleSSE(w, resp, reqRes.Info.EventID, respMeta)
		return
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProxyBodyBytes))
	if err != nil {
		http.Error(w, "tapwall: failed reading upstream response", http.StatusBadGateway)
		return
	}

	rawResp := formatRawResponse(resp.StatusCode, resp.Header, respBody)
	respRes, err := ps.pipeline.ProcessFrame(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqRes.Info.EventID, detector.FormatHTTP, respMeta, rawResp, nil)
	if err != nil {
		http.Error(w, "tapwall: cassette write failure", http.StatusInternalServerError)
		return
	}
	if respRes.Blocked {
		writeJSONError(w, http.StatusBadGateway, "upstream response blocked by tapwall firewall", respRes.Decision.Findings)
		return
	}

	copyProxyHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (ps *ProxyServer) handleSSE(w http.ResponseWriter, resp *http.Response, reqEventID uint64, respMeta []byte) {
	copyProxyHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Length")
	w.WriteHeader(resp.StatusCode)
	fl, _ := w.(http.Flusher)

	var buf bytes.Buffer
	br := bufio.NewReader(resp.Body)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			_, _ = w.Write(line)
			if fl != nil {
				fl.Flush()
			}
			if buf.Len()+len(line) <= maxProxyBodyBytes {
				buf.Write(line)
			}
		}
		if err != nil {
			break
		}
	}
	rawResp := formatRawResponse(resp.StatusCode, resp.Header, buf.Bytes())
	_, _ = ps.pipeline.ProcessFrame(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqEventID, detector.FormatHTTP, respMeta, rawResp, nil)
}

func formatRawRequest(r *http.Request, body []byte) []byte {
	var b bytes.Buffer
	reqURI := r.URL.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", r.Method, reqURI)
	if r.Host != "" {
		fmt.Fprintf(&b, "Host: %s\r\n", r.Host)
	}
	writeSortedHeaders(&b, r.Header, len(body))
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

func formatRawResponse(statusCode int, hdr http.Header, body []byte) []byte {
	var b bytes.Buffer
	statusText := http.StatusText(statusCode)
	if statusText == "" {
		statusText = "OK"
	}
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", statusCode, statusText)
	writeSortedHeaders(&b, hdr, len(body))
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

func writeSortedHeaders(b *bytes.Buffer, hdr http.Header, bodyLen int) {
	keys := make([]string, 0, len(hdr))
	hasCL := false
	for k := range hdr {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "transfer-encoding" || lk == "content-encoding" {
			continue
		}
		if lk == "content-length" {
			hasCL = true
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range hdr[k] {
			if strings.ToLower(k) == "content-length" {
				continue
			}
			fmt.Fprintf(b, "%s: %s\r\n", k, v)
		}
	}
	if bodyLen > 0 || hasCL {
		fmt.Fprintf(b, "Content-Length: %d\r\n", bodyLen)
	}
}

var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailers":            {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

func copyProxyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if _, skip := hopByHopHeaders[strings.ToLower(k)]; skip {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		if b == "" {
			return a
		}
		return a + "/" + b
	default:
		return a + b
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string, findings []firewall.Finding) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error    string             `json:"error"`
		Findings []firewall.Finding `json:"findings,omitempty"`
	}{
		Error:    msg,
		Findings: findings,
	})
}
