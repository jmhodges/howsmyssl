package main

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"expvar"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"log/slog"
	"mime"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cloud.google.com/go/logging"
	"github.com/jmhodges/howsmyssl/gzip"
	"github.com/jmhodges/howsmyssl/howhttp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
	"google.golang.org/api/option"
)

//go:embed templates/index.html
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	hstsHeaderValue = "max-age=631138519; includeSubdomains; preload"
)

var (
	httpsAddr      = flag.String("httpsAddr", "localhost:10443", "address to boot the HTTPS server on")
	httpAddr       = flag.String("httpAddr", "localhost:10080", "address to boot the HTTP server on")
	rawVHost       = flag.String("vhost", "localhost:10443", "public domain to use in redirects and templates")
	certPath       = flag.String("cert", "./config/development_cert.pem", "file path to the TLS certificate to serve with")
	keyPath        = flag.String("key", "./config/development_key.pem", "file path to the TLS key to serve with")
	acmeURL        = flag.String("acmeRedirect", "/s/", "URL to join with .well-known/acme paths and redirect to")
	allowListsFile = flag.String("allowListsFile", "", "file path to find the allowlists JSON file")
	googAcctConf   = flag.String("googAcctConf", "", "file path to a Google service account JSON configuration")
	allowLogName   = flag.String("allowLogName", "test_howsmyssl_allowance_checks", "the name to Google Cloud Logging log to send API allowance check data to")
	adminAddr      = flag.String("adminAddr", "localhost:4567", "address to boot the admin server on")
	headless       = flag.Bool("headless", false, "Run without templates")

	clientStatsInterval = flag.Duration("clientStatsInterval", 0, "how often to write, to stdout, counts of the TLS features clients offered (one count per report built, summed over all clients, rounded to tens; nothing is written for fewer than 100 reports, or for a feature that fewer than 10 offered). 0 turns the counting off; otherwise at least 1m")

	apiVars         = expvar.NewMap("api")
	staticVars      = expvar.NewMap("static")
	webVars         = expvar.NewMap("web")
	apiRequests     = new(expvar.Int)
	staticRequests  = new(expvar.Int)
	webRequests     = new(expvar.Int)
	apiStatuses     = newStatusStats(apiVars)
	staticStatuses  = newStatusStats(staticVars)
	webStatuses     = newStatusStats(webVars)
	commonRedirects = expvar.NewInt("common_redirects")
	allowReloads    = newAllowReloadStats(expvar.NewMap("allowlists"))

	nonAlphaNumeric = regexp.MustCompile("[^[:alnum:]]")

	index *template.Template
)

func main() {
	flag.Parse()
	t := time.Now()
	expvar.NewInt("start_time_epoch_secs").Set(t.Unix())
	expvar.NewString("start_time_timestamp").Set(t.Format(time.RFC3339))
	expvar.Publish("uptime_secs", expvar.Func(func() any {
		return int64(time.Since(t) / time.Second)
	}))
	expvar.Publish("uptime_dur", expvar.Func(func() any {
		return time.Since(t).String()
	}))

	routeHost, redirectHost := calculateDomains(*rawVHost, *httpsAddr)

	apiVars.Set("requests", apiRequests)
	staticVars.Set("requests", staticRequests)
	webVars.Set("requests", webRequests)

	tlsConf := makeTLSConfig(*certPath, *keyPath)

	tlsListener, err := tls.Listen("tcp", *httpsAddr, tlsConf)
	if err != nil {
		log.Fatalf("unable to listen for the HTTPS server on %s: %s", *httpsAddr, err)
	}
	plaintextListener, err := net.Listen("tcp", *httpAddr)
	if err != nil {
		log.Fatalf("unable to listen for the HTTP server on %s: %s", *httpAddr, err)
	}
	ns := expvar.NewMap("tls")
	l := howhttp.NewListener(tlsListener, ns)

	if *acmeURL != "" {
		if !strings.HasPrefix(*acmeURL, "/") &&
			!strings.HasPrefix(*acmeURL, "https://") &&
			!strings.HasPrefix(*acmeURL, "http://") {
			fmt.Fprintf(os.Stderr, "acmeRedirect must start with 'http://', 'https://', or '/' but does not: %#v\n", *acmeURL)
			os.Exit(1)
		}
	}

	am := &allowMaps{
		AllowTheseDomains: make(map[string]bool),
		AllowSubdomainsOn: make(map[string]bool),
		BlockedDomains:    make(map[string]bool),
	}
	ama := &atomic.Pointer[allowMaps]{}
	ama.Store(am)
	if *allowListsFile != "" {
		am, err := loadAllowMaps(*allowListsFile)
		if err != nil {
			log.Fatal(err)
		}
		ama.Store(am)
		allowReloads.succeeded(time.Now())
		alTick := time.NewTicker(20 * time.Second)
		go reloadAllowMapsForever(*allowListsFile, ama, alTick, allowReloads)
	}

	hostname, err := os.Hostname()
	if err != nil {
		log.Fatalf("unable to get hostname of local machine: %s", err)
	}

	var gclog logClient
	if *googAcctConf != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		googConf := loadGoogleServiceAccount(*googAcctConf)
		client, err := logging.NewClient(ctx,
			googConf.ProjectID,
			option.WithAuthCredentialsFile(option.ServiceAccount, *googAcctConf),
		)
		if err != nil {
			log.Fatalf("unable to make Google Cloud Logging client: %s", err)
		}
		client.OnError = func(err error) {
			log.Printf("goog logging error: %s", err)
		}
		err = client.Ping(ctx)
		if err != nil {
			// Requiring a working connection to Google Cloud Logging at boot
			// assumes that the uptime of Cloud Logging is better than our
			// uptime of configuration for this service. We're choosing to
			// believe we'll screw up our configuration more than that service
			// will be down. We may be wrong, but our deploys are fast when we
			// are.
			log.Fatalf("unable to ping Google Cloud Logging at boot time: %s", err)
		}
		gclog = client.Logger(*allowLogName)
	} else {
		gclog = nullLogClient{}
	}

	allowErrLogger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{AddSource: true})).WithGroup("originAllower.errors")
	oa := newOriginAllower(ama, hostname, gclog, expvar.NewMap("origins"), allowErrLogger)

	staticHandler := http.NotFoundHandler()
	webHandleFunc := http.NotFound
	if !*headless {
		index = loadIndex()
		staticHandler = makeStaticHandler(staticStatuses)
		webHandleFunc = handleWeb
	}

	stdoutLogger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	requestLogger := stdoutLogger.WithGroup("requests")
	reportStats, err = startClientStats(context.Background(), *clientStatsInterval, stdoutLogger.WithGroup("clientStats"))
	if err != nil {
		log.Fatal(err)
	}
	m := tlsMux(
		routeHost,
		redirectHost,
		*acmeURL,
		staticHandler,
		webHandleFunc,
		oa,
		requestLogger,
		stdoutLogger.WithGroup("originAllower"),
	)

	go func() {
		err := http.ListenAndServe(*adminAddr, nil)
		if err != nil {
			log.Fatalf("unable to open admin server: %s", err)
		}
	}()

	httpsSrv, err := howhttp.NewServer(l, m)
	if err != nil {
		log.Fatalf("unable to create custom TLS HTTPS server: %s", err)
	}

	httpSrv := &http.Server{
		Handler:      plaintextMux(redirectHost, requestLogger),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	// The addresses are the listeners' own, so that a port of 0 is logged as
	// the port that was bound. TestClientStatsInMain reads the HTTPS one from
	// this line.
	log.Printf("Booting HTTPS on %s and HTTP on %s", tlsListener.Addr(), plaintextListener.Addr())
	go func() {
		err := httpsSrv.Serve()
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("https server error: %s", err)
		}
	}()
	go func() {
		err := httpSrv.Serve(plaintextListener)
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %s", err)
		}
	}()

	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	wg := &sync.WaitGroup{}
	wg.Add(2)
	go func() {
		defer wg.Done()
		err := httpsSrv.Shutdown(ctx)
		if err != nil {
			log.Printf("error shutting down HTTPS: %s", err)
		}
	}()
	go func() {
		defer wg.Done()
		err := httpSrv.Shutdown(ctx)
		if err != nil {
			log.Printf("error shutting down HTTP: %s", err)
		}
	}()
	wg.Wait()
	cancel()
	gclog.Flush()
	reportStats.close()
}

// Returns routeHost, redirectHost
func calculateDomains(vhost, httpsAddr string) (string, string) {
	var routeHost, redirectHost string
	// Use cases to support:
	//   * Redirect to non-standard HTTPS port (that is, not 443) that is the same as the port we're booting the HTTPS server on.
	//   * Redirect to non-standard HTTPS port (not 443) that is not the same as the one the HTTPS server is booted on. (We are behind a proxy, or using a linux container, etc.)
	//   * Redirect to a host on the standard HTTPS port, 443, without including the port as it might mix up certain clients, or, at least, look uncool.
	//   * Do all of the above knowing that the host we are booting on with httpsAddr might not be the one we want to use in redirects and templates.

	// We drop the port from routeHost because http.ServeMux deliberately
	// doesn't match patterns against ports (see
	// https://golang.org/issue/10463).
	routeHost = vhost
	vport := ""
	if strings.Contains(vhost, ":") {
		var err error
		routeHost, vport, err = net.SplitHostPort(vhost)
		if err != nil {
			log.Fatalf("unable to parse vhost %q: %s", vhost, err)
		}
	}
	if routeHost == "" {
		routeHost, _, _ = net.SplitHostPort(httpsAddr)
		if routeHost == "" {
			routeHost = "localhost"
		}
	}

	// Don't commonRedirect to https://example.com:443, just https://example.com
	switch vport {
	case "", "443":
		redirectHost = routeHost
	default:
		redirectHost = vhost
	}
	return routeHost, redirectHost
}

func tlsMux(routeHost, redirectHost, acmeRedirectURL string, staticHandler http.Handler, webHandleFunc http.HandlerFunc, oa *originAllower, requestLogger *slog.Logger, allowLogger *slog.Logger) http.Handler {
	acmeRedirectURL = strings.TrimRight(acmeRedirectURL, "/")
	m := http.NewServeMux()
	m.Handle(routeHost+"/s/", staticHandler)
	m.Handle(routeHost+"/a/check", &apiHandler{oa: oa, allowLogger: allowLogger})
	m.HandleFunc(routeHost+"/", webHandleFunc)
	m.HandleFunc(routeHost+"/healthcheck", healthcheck)
	if routeHost != "" {
		m.HandleFunc("/healthcheck", healthcheck)
	}
	m.HandleFunc(routeHost+"/llms.txt", llmsTxt)
	m.Handle(routeHost+"/.well-known/acme-challenge/", acmeRedirect(acmeRedirectURL))
	if routeHost != "" {
		m.Handle("/", commonRedirect(redirectHost))
	}

	gzippedM := gzip.GZIPHandler(m, func(w http.ResponseWriter, r *http.Request) bool {
		return !strings.Contains(r.URL.Path, "/img/")
	})
	wrapper := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", hstsHeaderValue)
		// Every response says what it is in Content-Type, so a browser
		// has no reason to guess at it from the body.
		w.Header().Set("X-Content-Type-Options", "nosniff")

		// We always disconnect folks after their request is done to ensure
		// we don't keep our tls.Conn fork with it's extra large memory
		// needs (including the `clientHelloMsg`) around for too long. It
		// doesn't stop TLS resumption, which happens on a client's next
		// connection: SessionTicketsDisabled in makeTLSConfig does that. We
		// do this on all requests to avoid races. This works on even HTTP/2
		// because the Go HTTP server will send a GOAWAY frame if it sees
		// this header in the response.
		w.Header().Set("Connection", "close")

		gzippedM.ServeHTTP(w, r)
	})
	return logHandler{wrapper, requestLogger, "https"}
}

func plaintextMux(redirectHost string, requestLogger *slog.Logger) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/healthcheck", healthcheck)
	m.Handle("/", commonRedirect(redirectHost))
	return logHandler{m, requestLogger, "http"}
}

const htmlContentType = "text/html;charset=utf-8"

func renderHTML(r *http.Request, rep *connReport) ([]byte, int, string, error) {
	b, err := rep.html()
	if err != nil {
		return nil, 0, "", err
	}
	return b, http.StatusOK, htmlContentType, nil
}

func disallowedRenderJSON(r *http.Request, rep *connReport) ([]byte, int, string, error) {
	callback := r.FormValue("callback")
	sanitizedCallback := nonAlphaNumeric.ReplaceAll([]byte(callback), []byte(""))

	if len(sanitizedCallback) != 0 {
		body := fmt.Appendf(nil, "%s(%s);", sanitizedCallback, disallowedOriginBody)
		// Browsers won't run this code unless the status is OK.
		return body, http.StatusOK, "application/javascript", nil

	}
	return disallowedOriginBody, http.StatusBadRequest, "application/json", nil
}

func allowedRenderJSON(r *http.Request, rep *connReport) ([]byte, int, string, error) {
	parts, status, contentType, err := allowedRenderJSONParts(r, rep)
	if err != nil {
		return nil, 0, contentType, err
	}
	if len(parts) == 1 {
		return parts[0], status, contentType, nil
	}
	return bytes.Join(parts, nil), status, contentType, nil
}

// allowedRenderJSONParts is allowedRenderJSON with the body in the parts to
// write, in order. One of the parts is the connection's shared JSON itself,
// so a JSONP callback is put around it without copying it.
func allowedRenderJSONParts(r *http.Request, rep *connReport) ([][]byte, int, string, error) {
	callback := r.FormValue("callback")
	sanitizedCallback := nonAlphaNumeric.ReplaceAll([]byte(callback), []byte(""))

	marshalled, err := rep.json()
	if err != nil {
		return nil, 0, htmlContentType, err
	}
	if len(sanitizedCallback) > 0 {
		return [][]byte{append(sanitizedCallback, '('), marshalled, []byte(");")}, http.StatusOK, "application/javascript", nil
	}

	return [][]byte{marshalled}, http.StatusOK, "application/json", nil
}

func handleWeb(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.Error(w, "404 Not Found", http.StatusNotFound)
		return
	}
	webRequests.Add(1)
	handleTLSClientInfo(w, r, webStatuses, renderHTML)
}

var (
	// disallowedOriginBody's tls_version has a special format in order to
	// ensure that folks with weird JavaScript parsing conditions show their
	// users a failure. We've seen `tls_version.split(' ')[1] < 1.2` without any
	// other checks, so we have that 0 in there. The "Err" is intentionally 3
	// characters long to avoid anyone parsing it by character count. (We've not
	// seen that 3 char check, but I can imagine it.)
	disallowedOriginBody = []byte(`{"error": "See tls_version for the sign up link", "tls_version": "Err 0 The website calling howsmyssl.com's API has been making many calls and does not have a subscription. See https://subscriptions.howsmyssl.com/signup for how to get one."}`)
)

type apiHandler struct {
	oa          *originAllower
	allowLogger *slog.Logger
}

// maxAPIBodyBytes is the most of a request body the API will read. The API
// takes its two parameters, callback and key, from the query string, but
// r.FormValue also reads them from a form in the body, so a caller that
// posts them as a form keeps working. Nothing else in the body is used.
const maxAPIBodyBytes = 16 << 10

func (ah *apiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	apiRequests.Add(1)

	// Without this limit r.FormValue reads a form of many megabytes into
	// memory, and writes the files of a larger multipart form to disk.
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIBodyBytes)

	detectedDomain, ok := ah.oa.Allow(r)

	ah.allowLogger.InfoContext(r.Context(), "API allowance decision", "detectedDomain", detectedDomain, "allowed", ok, "originHeader", r.Header.Get("Origin"), "referrerHeader", r.Header.Get("Referer"))
	if !ok {
		handleTLSClientInfo(w, r, apiStatuses, disallowedRenderJSON)
		return
	}
	handleTLSClientInfoParts(w, r, apiStatuses, allowedRenderJSONParts)
}

// reportStats counts what clients offer across the reports that
// handleTLSClientInfo builds. It is nil, and counts nothing, unless
// -clientStatsInterval is set.
var reportStats *clientStats

func handleTLSClientInfo(w http.ResponseWriter, r *http.Request, statuses *statusStats, render func(*http.Request, *connReport) ([]byte, int, string, error)) {
	handleTLSClientInfoParts(w, r, statuses, func(r *http.Request, rep *connReport) ([][]byte, int, string, error) {
		bs, status, contentType, err := render(r, rep)
		return [][]byte{bs}, status, contentType, err
	})
}

// handleTLSClientInfoParts is handleTLSClientInfo for a render that returns
// the body as the parts to write, in order.
func handleTLSClientInfoParts(w http.ResponseWriter, r *http.Request, statuses *statusStats, render func(*http.Request, *connReport) ([][]byte, int, string, error)) {
	// Instead of using w.(http.Hijacker).Hijack to pull the underlying
	// connection, we grab the one we smuggled into the context for this
	// request. We do this smuggling instead of using http.Hijcker.Hijack to
	// avoid needing to do a bunch of connection management and HTTP response
	// formatting ourselves.
	w = &statWriter{w: w, stats: statuses}
	tc, ok := howhttp.SmuggledConn(r.Context())
	if !ok {
		log.Printf("handleTLSClientInfo: unable to retrieve smuggled *tls.Conn from request context")
		response500(w, r)
		return
	}
	rep := connReportFor(r, tc)
	if reportStats != nil {
		reportStats.observe(tc.ConnectionState(), rep.info.Rating)
	}
	parts, status, contentType, err := render(r, rep)
	if err != nil {
		log.Printf("handleTLSClientInfo: unable to execute render: %s\n", err)
		response500(w, r)
		return
	}
	defaultResponseHeaders(w.Header(), r, contentType)
	contentLength := int64(0)
	for _, bs := range parts {
		contentLength += int64(len(bs))
	}
	// We set Content-Length here to stay backwards compatiable with some
	// clients who wouldn't be able to handle a `Transfer-Encoding: chunked`
	// response. The Go http server won't automatically add it over a few KB.
	w.Header().Set("Content-Length", strconv.FormatInt(contentLength, 10))
	w.WriteHeader(status)
	for _, bs := range parts {
		if _, err := w.Write(bs); err != nil {
			return
		}
	}
}

func defaultResponseHeaders(h http.Header, _r *http.Request, contentType string) {
	h.Set("Content-Type", contentType)
	// Allow CORS requests from any domain, for easy API access
	h.Set("Access-Control-Allow-Origin", "*")
	// These responses describe the one connection they were sent on, so
	// a copy kept by a browser or a proxy is wrong for any other.
	h.Set("Cache-Control", "no-store")
}

func response500(w http.ResponseWriter, r *http.Request) {
	defaultResponseHeaders(w.Header(), r, "text/plain")
	w.WriteHeader(http.StatusInternalServerError)
	w.Write([]byte("500 Internal Server Error"))
}

func healthcheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(200)
	w.Write([]byte("ok"))
}

var llmsTxtBody = func() []byte {
	b, err := staticFS.ReadFile("static/llms.txt")
	if err != nil {
		panic(err)
	}
	return b
}()

// llmsTxt serves the llms.txt file (https://llmstxt.org/) that helps AI
// assistants describe howsmyssl.com's API and steer clients that only need
// the negotiated TLS version to tlsversion.com's smaller, stable API.
func llmsTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(llmsTxtBody)))
	w.WriteHeader(http.StatusOK)
	w.Write(llmsTxtBody)
}

func commonRedirect(redirectHost string) http.Handler {
	hf := func(w http.ResponseWriter, r *http.Request) {
		commonRedirects.Add(1)
		u := r.URL
		// Never set by the Go HTTP library.
		u.Scheme = "https"
		u.Host = redirectHost
		targetURL := u.String()

		// The response Content-Type/body depends on Accept, so always Vary
		// to keep shared caches from serving the wrong representation.
		w.Header().Add("Vary", "Accept")

		if acceptsJSON(r.Header["Accept"]) {
			// Setting Content-Type first stops Redirect from writing its
			// default text/html body; it still percent-encodes Location.
			w.Header().Set("Content-Type", "application/json")
			http.Redirect(w, r, targetURL, http.StatusMovedPermanently)
			// Return an empty JSON object for the redirect body.
			w.Write([]byte("{}"))
			return
		}

		http.Redirect(w, r, targetURL, http.StatusMovedPermanently)
	}
	return http.HandlerFunc(hf)
}

// acceptsJSON reports whether any Accept header value explicitly lists
// application/json with a non-zero quality value.
func acceptsJSON(acceptHeaders []string) bool {
	for _, h := range acceptHeaders {
		for part := range strings.SplitSeq(h, ",") {
			mt, params, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err != nil || mt != "application/json" {
				continue
			}
			if q, ok := params["q"]; ok {
				if f, err := strconv.ParseFloat(q, 64); err == nil && f == 0 {
					continue
				}
			}
			return true
		}
	}
	return false
}

func loadIndex() *template.Template {
	return template.Must(template.New("index.html").
		Funcs(template.FuncMap{"sentence": sentence, "ratingSpan": ratingSpan}).
		ParseFS(templatesFS, "templates/index.html"))
}

func makeTLSConfig(certPath, keyPath string) *tls.Config {
	kpr, err := newKeypairReloader(certPath, keyPath)
	if err != nil {
		log.Fatalf("unable to load TLS key cert pair %s: %s", certPath, err)
	}
	go reloadKeypairForever(kpr, time.NewTicker(1*time.Hour))
	tlsConf := &tls.Config{
		GetCertificate:           kpr.GetCertificate,
		NextProtos:               []string{"h2", "http/1.1"},
		PreferServerCipherSuites: true,
		MinVersion:               tls.VersionTLS10,
		// We resume no TLS sessions, at any version. The server hands out no
		// session tickets and ignores the tickets and TLS 1.3 PSKs that
		// clients offer, so every connection gets a full handshake and its
		// report is built from that handshake alone. (There is no session ID
		// cache to switch off: our crypto/tls fork keeps no sessions on the
		// server and never puts a session ID of its own in a ServerHello.)
		SessionTicketsDisabled: true,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_RC4_128_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
	}
	return tlsConf
}

func makeStaticHandler(stats *statusStats) http.HandlerFunc {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		log.Fatalf("unable to create static file sub-filesystem: %s", err)
	}
	h := http.StripPrefix("/s/", http.FileServer(http.FS(notFoundOnInvalidPath{sub})))
	return func(w http.ResponseWriter, r *http.Request) {
		staticRequests.Add(1)
		w = &statWriter{w: w, stats: stats}
		h.ServeHTTP(w, r)
	}
}

// notFoundOnInvalidPath is an fs.FS that answers a name fs.ValidPath refuses,
// like one that isn't valid UTF-8 ("/s/%ff"), with fs.ErrNotExist instead of
// the fs.ErrInvalid that fs.Sub gives. http.FileServer turns fs.ErrInvalid into
// a 500, and a request for a file we don't have is a 404.
type notFoundOnInvalidPath struct {
	fs.FS
}

func (f notFoundOnInvalidPath) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if errors.Is(err, fs.ErrInvalid) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return file, err
}

func ratingSpan(r rating) template.HTML {
	class := ""
	switch r {
	case okay:
		class = "okay"
	case improvable:
		class = "improvable"
	case bad:
		class = "bad"
	}
	return template.HTML(class)
}

func sentence(parts []string) string {
	if len(parts) == 1 {
		return parts[0] + "."
	}
	commaed := parts[:len(parts)-1]
	return strings.Join(commaed, ", ") + ", and " + parts[len(parts)-1] + "."
}

type logHandler struct {
	inner         http.Handler
	requestLogger *slog.Logger
	proto         string
}

// ServeHTTP runs the inner handler and then logs the request once, so that the
// log line can include the response's status, size, and how long it took.
func (h logHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	lw := &logResponseWriter{ResponseWriter: w}
	// Handlers are allowed to change r.URL (commonRedirect does), so we copy
	// it to log the URL that was actually requested.
	requestURL := *r.URL
	// The logging is deferred so that a request whose handler panics still
	// gets a log line. We don't recover the panic; net/http handles that.
	defer h.log(lw, r, &requestURL, start)
	h.inner.ServeHTTP(lw, r)
	lw.finished = true
}

func (h logHandler) log(lw *logResponseWriter, r *http.Request, requestURL *url.URL, start time.Time) {
	duration := time.Since(start)
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = "0.0.0.0"
	}
	proto := h.proto
	if proto == "" {
		proto = "unknown"
	}
	referrer := r.Header.Get("Referer")
	if referrer == "" {
		referrer = "noreferrer"
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = "noorigin"
	}
	userAgent := r.Header.Get("User-Agent")
	if userAgent == "" {
		userAgent = "nouseragent"
	}
	tlsConn, ok := howhttp.SmuggledConn(r.Context())
	tlsVersion := "none"
	if ok && tlsConn != nil {
		version := tlsConn.ConnectionState().Version
		tlsVersion = actualSupportedVersions[version]
	}
	h.requestLogger.InfoContext(r.Context(), "request", "host", host, "proto", proto, "requestURL", requestURL, "referrerHeader", referrer, "originHeader", origin, "userAgent", userAgent, "tlsVersion", tlsVersion, "httpVersion", r.Proto, "status", lw.loggedStatus(), "bytes", lw.bytes, "duration", duration)
}

// logResponseWriter records the status code and the number of body bytes the
// handlers wrote so that logHandler can log them after the request is done.
//
// It deliberately implements only http.ResponseWriter and Unwrap. Code that
// needs the optional interfaces of the underlying ResponseWriter (flushing,
// deadlines, and so on) should use http.NewResponseController, which finds them
// through Unwrap on both HTTP/1.1 and HTTP/2.
type logResponseWriter struct {
	http.ResponseWriter
	status   int   // the first non-informational status code written, or 0
	bytes    int64 // body bytes the handlers wrote (after gzip, if any)
	finished bool  // the inner handler returned instead of panicking
}

func (lw *logResponseWriter) WriteHeader(statusCode int) {
	// Informational (1xx) headers can be sent many times before the real
	// status, except for 101 Switching Protocols which is final.
	informational := statusCode >= 100 && statusCode <= 199 && statusCode != http.StatusSwitchingProtocols
	if lw.status == 0 && !informational {
		lw.status = statusCode
	}
	lw.ResponseWriter.WriteHeader(statusCode)
}

func (lw *logResponseWriter) Write(bs []byte) (int, error) {
	if lw.status == 0 {
		lw.status = http.StatusOK
	}
	n, err := lw.ResponseWriter.Write(bs)
	lw.bytes += int64(n)
	return n, err
}

// Unwrap returns the underlying http.ResponseWriter for the benefit of
// http.ResponseController.
func (lw *logResponseWriter) Unwrap() http.ResponseWriter {
	return lw.ResponseWriter
}

// loggedStatus returns the status code to log. A handler that returns without
// writing anything gets an implicit 200 from net/http. A handler that panics
// before writing anything gets no response at all, which we log as 0.
func (lw *logResponseWriter) loggedStatus() int {
	if lw.status == 0 && lw.finished {
		return http.StatusOK
	}
	return lw.status
}

// acmeRedirect is a string that represents the base URL (e.g.
// "https://example.com") to redirect to for ACME challenges. The paths appended
// to this base URL will include the `/.well-known/acme-challenge/` prefix. If
// the base URL is empty, a 404 error will be returned. If the original path was
// for "/.well-known/acme-challenge/" exactly, a 200 OK will be returned with an
// empty body.
type acmeRedirect string

func (a acmeRedirect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The path goes into Location as the client escaped it. r.URL.Path is
	// decoded, so "%3F" or "%2F" there would change where the redirect goes,
	// and "%00" would put a raw control byte in the header.
	p := r.URL.EscapedPath()
	if string(a) == "" {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if p == "/.well-known/acme-challenge/" {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.URL.RawQuery != "" {
		p += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, string(a)+p, http.StatusFound)
}
