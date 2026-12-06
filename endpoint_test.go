package secret_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gokern/secret"
)

const (
	opGet           = "Get"
	hostRPC         = "https://api.example.com"
	unparseableText = "<unparseable endpoint>"
)

var (
	errPlain   = errors.New("plain")
	errContext = errors.New("context")
)

func TestEndpoint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"token in path", "https://rpc.example.com/v2/abcdef0123456789", "https://rpc.example.com"},
		{
			"userinfo",
			"postgres://user:p4ss@db.example.com:5432/app?sslmode=disable",
			"postgres://db.example.com:5432",
		},
		{
			"query token",
			"https://api.example.com/v1/prices?api_key=SECRET",
			hostRPC,
		},
		{"fragment", "wss://node.example.com/ws#SECRET", "wss://node.example.com"},
		{"port", "http://localhost:8545/SECRET", "http://localhost:8545"},
		{"ipv6", "http://[::1]:8545/SECRET", "http://[::1]:8545"},
		{"bare host and path", hostRPC, hostRPC},
		{"empty", "", "://"},
		{
			"unparseable control character",
			"https://api.example.com/SECRET\x7f",
			unparseableText,
		},
		{"unparseable colon in first segment", "1:SECRET", unparseableText},
		{"unparseable port", "https://host:SECRET/x", unparseableText},
		{"unparseable percent", "https://host/%zz-SECRET", unparseableText},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := secret.Endpoint(tc.raw)

			assert.Equal(t, tc.want, got)
			assert.NotContains(t, got, "SECRET")
			assert.NotContains(t, got, "p4ss")
		})
	}
}

func TestStripURLError_nilAndForeignErrorsPassThrough(t *testing.T) {
	t.Parallel()

	require.NoError(t, secret.StripURLError(nil))

	plain := errPlain

	assert.Same(t, plain, secret.StripURLError(plain))
}

func TestStripURLError_dropsTheURLKeepsOpAndCause(t *testing.T) {
	t.Parallel()

	const token = "tok-123456"

	stdErr := &url.Error{
		Op:  "Get",
		URL: "https://rpc.example.com/" + token,
		Err: errNoHost,
	}

	require.Contains(t, stdErr.Error(), token, "precondition: the stdlib error leaks")

	got := secret.StripURLError(stdErr)

	require.Error(t, got)
	assert.NotContains(t, got.Error(), token)
	assert.NotContains(t, got.Error(), "https://")
	assert.Equal(t, "Get: dial tcp: lookup rpc.example.com: no such host", got.Error())
}

func TestStripURLError_findsTheURLErrorInsideWrapping(t *testing.T) {
	t.Parallel()

	const token = "tok-123456"

	stdErr := &url.Error{Op: "Post", URL: "https://x.example/" + token, Err: assert.AnError}
	wrapped := errors.Join(errContext, stdErr)

	got := secret.StripURLError(wrapped)

	require.Error(t, got)
	assert.NotContains(t, got.Error(), token)
	require.ErrorIs(t, got, assert.AnError)
}

func TestStripURLError_nestedURLErrorsAreAllStripped(t *testing.T) {
	t.Parallel()

	inner := &url.Error{Op: "Head", URL: "https://redirect.example/INNER", Err: assert.AnError}
	outer := &url.Error{Op: opGet, URL: "https://first.example/OUTER", Err: inner}

	got := secret.StripURLError(outer)

	require.Error(t, got)
	assert.NotContains(t, got.Error(), "INNER")
	assert.NotContains(t, got.Error(), "OUTER")
	assert.Equal(t, "Get: Head: "+assert.AnError.Error(), got.Error())
}

func TestStripURLError_connectionRefusedStaysDiagnosable(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig

	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	addr := listener.Addr().String()
	require.NoError(t, listener.Close())

	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		"http://"+addr+"/token-SECRET?key=SECRET",
		http.NoBody,
	)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.Error(t, err)
	require.Contains(t, err.Error(), "SECRET", "precondition: the stdlib error leaks")

	got := secret.StripURLError(err)

	assert.NotContains(t, got.Error(), "SECRET")
	assert.Contains(t, got.Error(), addr, "the host stays in the cause")
	assert.Contains(t, got.Error(), "refused")

	opErr, ok := errors.AsType[*net.OpError](got)
	require.True(t, ok)
	assert.Equal(t, "dial", opErr.Op)
}

func TestStripURLError_dnsFailureStaysDiagnosable(t *testing.T) {
	t.Parallel()

	// A dialer that fails the way a resolver does, so the test needs no network.
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.DNSError{
				Err:        "no such host",
				Name:       "no-such-host.invalid",
				IsNotFound: true,
			}
		},
	}}

	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		"http://no-such-host.invalid/SECRET",
		http.NoBody,
	)
	require.NoError(t, err)

	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.Error(t, err)
	require.Contains(t, err.Error(), "SECRET", "precondition: the stdlib error leaks")

	got := secret.StripURLError(err)

	assert.NotContains(t, got.Error(), "SECRET")

	dnsErr, ok := errors.AsType[*net.DNSError](got)
	require.True(t, ok, "got %v", got)
	assert.Equal(t, "no-such-host.invalid", dnsErr.Name)
}

func TestStripURLError_tlsFailureStaysDiagnosable(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)

	// The default client does not trust the test server's certificate.
	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		srv.URL+"/SECRET",
		http.NoBody,
	)
	require.NoError(t, err)

	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}).Do(
		req,
	)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.Error(t, err)
	require.Contains(t, err.Error(), "SECRET", "precondition: the stdlib error leaks")

	got := secret.StripURLError(err)

	assert.NotContains(t, got.Error(), "SECRET")
	assert.Contains(t, got.Error(), "certificate")
}

func TestStripURLError_timeoutIsStillATimeout(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	srv := httptest.NewServer(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }),
	)

	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	t.Cleanup(cancel)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/SECRET", http.NoBody)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}

	require.Error(t, err)

	got := secret.StripURLError(err)

	assert.NotContains(t, got.Error(), "SECRET")
	require.ErrorIs(t, got, context.DeadlineExceeded)

	timeout, ok := errors.AsType[interface {
		error
		Timeout() bool
	}](got)
	require.True(t, ok)
	assert.True(t, timeout.Timeout())
	assert.NotContains(t, got.Error(), srv.URL)
}

func TestStripURLError_parseFailureDoesNotQuoteTheInput(t *testing.T) {
	t.Parallel()

	badPort := "1x2"
	_, err := url.Parse("https://user:SECRET@host:" + badPort + "/path")
	require.Error(t, err)
	require.Contains(t, err.Error(), "1x2", "precondition: the stdlib error quotes the input")

	got := secret.StripURLError(err)

	assert.Equal(t, "parse: invalid URL", got.Error())
}
