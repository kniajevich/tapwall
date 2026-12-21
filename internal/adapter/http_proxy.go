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

	"github.com/kniajevich/tapwall/internal/budget"
	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/detector"
	"github.com/kniajevich/tapwall/internal/firewall"
)

const maxProxyBodyBytes = 16 * 1024 * 1024

var errBodyTooLarge = errors.New("body exceeds 16 MiB limit")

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
	if host, _, err := net.SplitHostPort(cfg.ListenAddr); err == nil && host != "" && !strings.EqualFold(host, "localhost") {
		if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && p != nil && p.WarnOut != nil {
			_, _ = fmt.Fprintf(p.WarnOut, "[tapwall:WARN] proxy bound to non-loopback address %q; do not expose without external auth/TLS\n", cfg.ListenAddr)
		}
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

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errBodyTooLarge
	}
	return b, nil
}

func (ps *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqBody, err := readBoundedBody(r.Body, maxProxyBodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "tapwall: request body exceeds 16 MiB limit", nil)
			return
		}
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

	var res budget.Reservation
	if ps.pipeline != nil && ps.pipeline.Budget != nil {
		var berr error
		res, berr = ps.pipeline.Budget.CheckRequest(reqBody)
		if berr != nil {
			findings := []firewall.Finding{{Rule: "FW_BUDGET", Reason: berr.Error()}}
			respMeta, _ := json.Marshal(struct {
				HTTPMethod string `json:"http_method"`
				HTTPPath   string `json:"http_path"`
				HTTPStatus int    `json:"http_status"`
			}{HTTPMethod: r.Method, HTTPPath: r.URL.Path, HTTPStatus: http.StatusPaymentRequired})
			ps.writeAndRecordErrorResp(w, http.StatusPaymentRequired, reqRes.Info.EventID, respMeta, berr.Error(), findings)
			return
		}
	}

	forwardBody := reqBody
	if ps.pipeline != nil && ps.pipeline.Budget != nil && ps.pipeline.Budget.Enabled() {
		forwardBody = injectOpenAIStreamUsage(r.URL.Path, reqBody)
	}

	targetURL := *ps.upstream
	targetURL.Path = singleJoiningSlash(ps.upstream.Path, r.URL.Path)
	targetURL.RawQuery = r.URL.RawQuery

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bytes.NewReader(forwardBody))
	if err != nil {
		ps.pipeline.Budget.Release(res)
		http.Error(w, "tapwall: invalid upstream request", http.StatusBadGateway)
		return
	}
	copyProxyHeaders(outReq.Header, r.Header)
	outReq.Header.Del("Accept-Encoding")
	outReq.Header.Del("Content-Length")
	outReq.Host = ps.upstream.Host

	resp, err := ps.client.Do(outReq)
	if err != nil {
		ps.pipeline.Budget.Release(res)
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
		ps.handleSSE(w, resp, reqRes.Info.EventID, respMeta, res)
		return
	}

	respBody, err := readBoundedBody(resp.Body, maxProxyBodyBytes)
	if err != nil {
		ps.pipeline.Budget.Release(res)
		if errors.Is(err, errBodyTooLarge) {
			ps.writeAndRecordErrorResp(w, http.StatusBadGateway, reqRes.Info.EventID, respMeta, "tapwall: upstream response exceeds 16 MiB limit", nil)
			return
		}
		http.Error(w, "tapwall: failed reading upstream response", http.StatusBadGateway)
		return
	}

	ps.pipeline.Budget.Commit(res, respBody)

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
	ps.setBudgetHeaders(w.Header(), false)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (ps *ProxyServer) setBudgetHeaders(h http.Header, preStream bool) {
	if ps.pipeline == nil || ps.pipeline.Budget == nil {
		return
	}
	st := ps.pipeline.Budget.Status()
	if preStream {
		h.Set("X-Tapwall-Spent-Before-USD", fmt.Sprintf("%.6f", st.SpentUSD()))
	} else {
		h.Set("X-Tapwall-Spent-USD", fmt.Sprintf("%.6f", st.SpentUSD()))
	}
	if st.CapNano > 0 {
		h.Set("X-Tapwall-Cap-USD", fmt.Sprintf("%.6f", st.CapUSD()))
	}
}

func (ps *ProxyServer) writeAndRecordErrorResp(w http.ResponseWriter, status int, reqEventID uint64, respMeta []byte, msg string, findings []firewall.Finding) {
	errBody := marshalJSONError(msg, findings)
	errHdr := http.Header{"Content-Type": []string{"application/json"}}
	rawResp := formatRawResponse(status, errHdr, errBody)
	_, _ = ps.pipeline.ProcessFrame(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqEventID, detector.FormatHTTP, respMeta, rawResp, nil)
	w.Header().Set("Content-Type", "application/json")
	ps.setBudgetHeaders(w.Header(), false)
	w.WriteHeader(status)
	_, _ = w.Write(errBody)
}

func (ps *ProxyServer) handleSSE(w http.ResponseWriter, resp *http.Response, reqEventID uint64, respMeta []byte, res budget.Reservation) {
	fl, _ := w.(http.Flusher)
	headersSent := false
	sendHeaders := func() {
		if headersSent {
			return
		}
		copyProxyHeaders(w.Header(), resp.Header)
		w.Header().Del("Content-Length")
		w.Header().Del("Content-Encoding")
		ps.setBudgetHeaders(w.Header(), true)
		w.WriteHeader(resp.StatusCode)
		headersSent = true
	}

	// Bound upstream SSE reader memory to 16 MiB + 1 even if stream omits newlines.
	limitedBody := io.LimitReader(resp.Body, int64(maxProxyBodyBytes)+1)
	br := bufio.NewReader(limitedBody)

	var buf bytes.Buffer
	rawReadBytes := 0
	var blockedDec *firewall.Decision
	var warnFindings []firewall.Finding
	var warnFlags uint32
	budgetAborted := false

	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			rawReadBytes += len(line)
			if rawReadBytes > maxProxyBodyBytes {
				ps.pipeline.Budget.Commit(res, buf.Bytes())
				if !headersSent {
					ps.writeAndRecordErrorResp(w, http.StatusBadGateway, reqEventID, respMeta, "tapwall: upstream SSE response exceeds 16 MiB limit", nil)
				} else {
					sseLimit := []byte("\nevent: tapwall_error\ndata: {\"error\":\"response exceeded 16 MiB limit\"}\n\n")
					_, _ = w.Write(sseLimit)
					if fl != nil {
						fl.Flush()
					}
					buf.Write(sseLimit)
					rawResp := formatRawResponse(resp.StatusCode, resp.Header, buf.Bytes())
					_, _ = ps.pipeline.ProcessFrame(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqEventID, detector.FormatHTTP, respMeta, rawResp, nil)
				}
				return
			}

			if ps.pipeline != nil && ps.pipeline.Budget != nil && ps.pipeline.Budget.CheckStreamDelta(&res, rawReadBytes) {
				budgetAborted = true
				break
			}

			casLine := line
			if ps.pipeline != nil && ps.pipeline.Firewall != nil {
				dec := ps.pipeline.Firewall.EvaluateStateless(firewall.EventContext{
					Source:  cassette.SourceHTTPUpstream,
					Op:      cassette.OpHTTPResp,
					Meta:    respMeta,
					Payload: line,
				})
				if dec.Redacted != nil {
					casLine = dec.Redacted
					warnFlags |= cassette.FlagRedacted
				}
				if dec.Action == firewall.ActionBlock {
					decCopy := dec
					decCopy.Redacted = nil
					blockedDec = &decCopy
					if dec.Redacted != nil {
						buf.Write(casLine)
					}
					break
				}
				if dec.Action == firewall.ActionWarn && len(dec.Findings) > 0 {
					warnFindings = append(warnFindings, dec.Findings...)
					warnFlags |= dec.Flags
				}
			}

			sendHeaders()
			_, _ = w.Write(line)
			if fl != nil {
				fl.Flush()
			}
			buf.Write(casLine)
		}
		if err != nil {
			break
		}
	}

	ps.pipeline.Budget.Commit(res, buf.Bytes())

	if budgetAborted {
		msg := ps.pipeline.Budget.Status().TripReason
		if !headersSent {
			ps.writeAndRecordErrorResp(w, http.StatusPaymentRequired, reqEventID, respMeta, msg, nil)
		} else {
			sseErr := []byte(fmt.Sprintf("event: tapwall_error\ndata: {\"error\":%q}\n\n", msg))
			buf.Write(sseErr)
			rawResp := formatRawResponse(resp.StatusCode, resp.Header, buf.Bytes())
			_, _ = ps.pipeline.ProcessFrame(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqEventID, detector.FormatHTTP, respMeta, rawResp, nil)
			_, _ = w.Write(sseErr)
			if fl != nil {
				fl.Flush()
			}
		}
		return
	}

	if blockedDec != nil {
		if !headersSent {
			errBody := marshalJSONError("upstream SSE response blocked by tapwall firewall", blockedDec.Findings)
			errHdr := http.Header{"Content-Type": []string{"application/json"}}
			rawResp := formatRawResponse(http.StatusBadGateway, errHdr, errBody)
			_, _ = ps.pipeline.RecordDecision(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqEventID, detector.FormatHTTP, respMeta, rawResp, *blockedDec)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(errBody)
		} else {
			sseErr := []byte("event: tapwall_error\ndata: {\"error\":\"blocked by tapwall firewall\"}\n\n")
			buf.Write(sseErr)
			rawResp := formatRawResponse(resp.StatusCode, resp.Header, buf.Bytes())
			_, _ = ps.pipeline.RecordDecision(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqEventID, detector.FormatHTTP, respMeta, rawResp, *blockedDec)
			_, _ = w.Write(sseErr)
			if fl != nil {
				fl.Flush()
			}
		}
		return
	}

	if !headersSent {
		sendHeaders()
	}
	rawResp := formatRawResponse(resp.StatusCode, resp.Header, buf.Bytes())
	if len(warnFindings) > 0 {
		_, _ = ps.pipeline.RecordDecision(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqEventID, detector.FormatHTTP, respMeta, rawResp, firewall.Decision{
			Action:   firewall.ActionWarn,
			Flags:    warnFlags,
			Findings: warnFindings,
		})
		return
	}
	_, _ = ps.pipeline.ProcessFrame(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, reqEventID, detector.FormatHTTP, respMeta, rawResp, nil)
}

func injectOpenAIStreamUsage(path string, reqBody []byte) []byte {
	if !strings.Contains(strings.ToLower(path), "chat/completions") || len(reqBody) == 0 || len(reqBody) > 1024*1024 {
		return reqBody
	}
	var obj map[string]any
	if err := json.Unmarshal(reqBody, &obj); err != nil {
		return reqBody
	}
	stream, _ := obj["stream"].(bool)
	if !stream {
		return reqBody
	}
	if _, has := obj["stream_options"]; has {
		return reqBody
	}
	obj["stream_options"] = map[string]any{"include_usage": true}
	out, err := json.Marshal(obj)
	if err != nil {
		return reqBody
	}
	return out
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

func marshalJSONError(msg string, findings []firewall.Finding) []byte {
	b, _ := json.Marshal(struct {
		Error    string             `json:"error"`
		Findings []firewall.Finding `json:"findings,omitempty"`
	}{
		Error:    msg,
		Findings: findings,
	})
	return append(b, '\n')
}

func writeJSONError(w http.ResponseWriter, status int, msg string, findings []firewall.Finding) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(marshalJSONError(msg, findings))
}
