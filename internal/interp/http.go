package interp

// http.go — HTTP request execution.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

var osStderr = os.Stderr

// Result is the outcome of one HTTP request.
type Result struct {
	Status  int
	Method  string
	URL     string
	Headers http.Header
	Body    []byte
	JSON    any
	Dur     time.Duration
	Err     error
}

func (r *Runner) execRequestStmt(ctx *Ctx, s *ast.RequestStmt, scan string) error {
	path, err := r.interpString(s.Path, ctx)
	if err != nil {
		return fmt.Errorf("request path: %w", err)
	}
	res, err := r.doRequest(ctx, s.Method, path, s.Kind, s.Body, nil)
	if err != nil {
		return fmt.Errorf("%s %s: %w", s.Method, path, err)
	}
	_ = res
	return nil
}

// doRequest runs one paced, retried HTTP request and stores response vars.
func (r *Runner) doRequest(ctx *Ctx, method, path, kind string, bodyExpr ast.Expr, extra map[string]string) (*Result, error) {
	return r.doRequestFull(ctx, method, path, kind, bodyExpr, extra, nil, false)
}

// doRequestFull is doRequest with cookie injection and an auth-stripping
// switch (used by `detect access` to test unauthenticated reachability).
func (r *Runner) doRequestFull(ctx *Ctx, method, path, kind string, bodyExpr ast.Expr, extraHeaders map[string]string, extraCookies map[string]string, stripAuth bool) (*Result, error) {
	// pacing
	if r.rate > 0 {
		interval := time.Duration(float64(time.Second) / r.rate)
		if elapsed := time.Since(r.lastReq); elapsed < interval {
			time.Sleep(interval - elapsed)
		}
	}
	if r.delay > 0 {
		time.Sleep(r.delay)
	}
	r.lastReq = time.Now()

	body := ""
	if kind != "" {
		if bodyExpr == nil {
			return nil, fmt.Errorf("%s body needs a value", kind)
		}
		v, err := r.evalExpr(ctx, bodyExpr)
		if err != nil {
			return nil, err
		}
		switch kind {
		case "json":
			obj, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("json body must be an object literal { k: v }, got %T", v)
			}
			b, err := json.Marshal(obj)
			if err != nil {
				return nil, err
			}
			body = string(b)
		case "xml", "rawjson":
			body = asString(v)
		case "form":
			obj, ok := v.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("form body must be an object literal { k: v }, got %T", v)
			}
			vals := url.Values{}
			for k, vv := range obj {
				vals.Set(k, formatValue(vv))
			}
			body = vals.Encode()
		case "body":
			body = asString(v)
		}
	}

	full, err := r.buildTarget(path)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(full)
	if err != nil {
		return nil, fmt.Errorf("bad url %q: %v", full, err)
	}
	applyDefaults(u, r.defQuery)
	fullURL := u.String()

	client := r.buildClient()
	var resp *Result
	for attempt := 0; attempt <= r.retries; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 400 * time.Millisecond)
		}
		req, err := http.NewRequest(method, fullURL, bytes.NewReader([]byte(body)))
		if err != nil {
			return nil, err
		}
		switch kind {
		case "json":
			req.Header.Set("Content-Type", "application/json")
		case "form":
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		case "xml":
			req.Header.Set("Content-Type", "application/xml")
		case "rawjson":
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range r.defHeaders {
			if strings.EqualFold(k, "Content-Type") && kind != "" {
				continue
			}
			req.Header.Set(k, v)
		}
		for k, v := range extraHeaders {
			if strings.EqualFold(k, "Host") {
				req.Host = v // Host header injection support
				continue
			}
			req.Header.Set(k, v)
		}
		switch r.authKind {
		case "bearer":
			if !stripAuth {
				req.Header.Set("Authorization", "Bearer "+r.authVal)
			}
		case "basic":
			if !stripAuth {
				req.SetBasicAuth(r.authUser, r.authPass)
			}
		case "apikey":
			if !stripAuth {
				req.Header.Set("X-API-Key", r.authVal)
			}
		}
		for k, v := range r.defCookies {
			if !stripAuth {
				req.AddCookie(&http.Cookie{Name: k, Value: v})
			}
		}
		for k, v := range extraCookies {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		start := time.Now()
		hresp, err := client.Do(req)
		if err != nil {
			if attempt < r.retries {
				continue
			}
			resp = &Result{Err: err, URL: fullURL, Method: method, Dur: time.Since(start)}
			break
		}
		b, rerr := io.ReadAll(io.LimitReader(hresp.Body, 10<<20))
		hresp.Body.Close()
		if rerr != nil && attempt < r.retries {
			continue
		}
		res := &Result{Status: hresp.StatusCode, Method: method, URL: fullURL, Body: b, Headers: hresp.Header, Dur: time.Since(start)}
		var jv any
		if jerr := json.Unmarshal(b, &jv); jerr == nil {
			res.JSON = jv
		}
		resp = res
		if resp.Status >= 500 && attempt < r.retries {
			continue
		}
		break
	}
	r.setRespVars(ctx, resp)
	if r.Opts.Verbose && !r.Opts.Silent {
		if resp.Err != nil {
			fmt.Fprintf(osStderr, "[frodon] %s %s — ERROR %v\n", resp.Method, resp.URL, resp.Err)
		} else {
			fmt.Fprintf(osStderr, "[frodon] %s %s → %d (%s)\n", resp.Method, resp.URL, resp.Status, resp.Dur)
		}
	}
	return resp, nil
}

func (r *Runner) setRespVars(ctx *Ctx, resp *Result) {
	sc := ctx.Scopes[len(ctx.Scopes)-1]
	if resp.Err != nil {
		sc["status"] = nil
		sc["body"] = ""
		sc["time_ms"] = float64(resp.Dur.Milliseconds())
		sc["url"] = resp.URL
		sc["method"] = resp.Method
		sc["headers"] = map[string]any{}
		sc["__json"] = nil
		sc["__headers"] = map[string]string{}
		return
	}
	sc["status"] = float64(resp.Status)
	sc["body"] = string(resp.Body)
	sc["time_ms"] = float64(resp.Dur.Milliseconds())
	sc["url"] = resp.URL
	sc["method"] = resp.Method
	hm := map[string]any{}
	hstr := map[string]string{}
	for k, vs := range resp.Headers {
		if len(vs) > 0 {
			hm[k] = vs[0]
			hstr[k] = vs[0]
		}
	}
	sc["headers"] = hm
	sc["__headers"] = hstr
	sc["__json"] = resp.JSON
}

// buildClient creates an http.Client reflecting current settings.
func (r *Runner) buildClient() *http.Client {
	r.clientMu.Lock()
	defer r.clientMu.Unlock()
	key := fmt.Sprintf("%v|%v|%v|%v", r.insecure, r.proxy, r.followMax, r.timeout)
	if r.client != nil && r.clientKey == key {
		return r.client
	}
	t := &http.Transport{}
	if r.proxy != "" {
		if pu, err := url.Parse(r.proxy); err == nil {
			t.Proxy = http.ProxyURL(pu)
		}
	}
	if r.insecure {
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec — intentional, opt-in via `insecure`
	}
	c := &http.Client{Timeout: r.timeout, Transport: t}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if r.followMax <= 0 {
			return http.ErrUseLastResponse
		}
		if len(via) >= r.followMax {
			return fmt.Errorf("redirect limit (%d) reached", r.followMax)
		}
		return nil
	}
	r.client, r.clientKey = c, key
	return c
}
