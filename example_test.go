package secret_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"

	"github.com/gokern/secret"
)

var errNoHost = errors.New("dial tcp: lookup rpc.example.com: no such host")

func ExampleValue() {
	type Config struct {
		Host   string       `json:"host"`
		APIKey secret.Value `json:"apiKey"`
	}

	cfg := Config{Host: "api.example.com", APIKey: "k-12345"}

	fmt.Printf("%+v\n", cfg)

	out, err := json.Marshal(cfg) //nolint:gosec // marshals as [REDACTED]
	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println(string(out))
	fmt.Println(cfg.APIKey.Reveal())
	// Output:
	// {Host:api.example.com APIKey:[REDACTED]}
	// {"host":"api.example.com","apiKey":"[REDACTED]"}
	// k-12345
}

func ExampleValue_LogValue() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) == 0 && attr.Key == slog.TimeKey {
				return slog.Attr{}
			}

			return attr
		},
	}))

	logger.Info("connecting", "token", secret.Value("k-12345"))
	// Output: level=INFO msg=connecting token=[REDACTED]
}

func ExampleEndpoint() {
	fmt.Println(secret.Endpoint("https://user:pass@rpc.example.com/v2/0123abcd?key=k"))
	fmt.Println(secret.Endpoint("https://rpc.example.com/%zz"))
	// Output:
	// https://rpc.example.com
	// <unparseable endpoint>
}

func ExampleStripURLError() {
	// A failed http.Client call returns a *url.Error that repeats the URL.
	err := &url.Error{
		Op:  "Get",
		URL: "https://rpc.example.com/v2/0123abcd",
		Err: errNoHost,
	}

	fmt.Println(err)
	fmt.Println(secret.StripURLError(err))
	// Output:
	// Get "https://rpc.example.com/v2/0123abcd": dial tcp: lookup rpc.example.com: no such host
	// Get: dial tcp: lookup rpc.example.com: no such host
}
