package secret_test

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gokern/secret"
)

const raw = "hunter2-do-not-print"

var (
	_ fmt.Formatter          = secret.Value("")
	_ fmt.Stringer           = secret.Value("")
	_ fmt.GoStringer         = secret.Value("")
	_ json.Marshaler         = secret.Value("")
	_ encoding.TextMarshaler = secret.Value("")
	_ slog.LogValuer         = secret.Value("")
)

type config struct {
	Name  string        `json:"name"`
	Token secret.Value  `json:"token"`
	Ptr   *secret.Value `json:"ptr"`
}

func TestValue_fmtRedactsUnderEveryVerb(t *testing.T) {
	t.Parallel()

	val := secret.Value(raw)
	verbs := []string{
		"%v",
		"%+v",
		"%#v",
		"%s",
		"%q",
		"%x",
		"%X",
		"%d",
		"%t",
		"%T",
		"%10s",
		"%-10v",
		"%.2s",
		"%+q",
		"%#x",
		"%08d",
	}

	for _, verb := range verbs {
		out := fmt.Sprintf(verb, val)

		assert.NotContains(t, out, raw, verb)
		assert.NotContains(t, out, "hunter", verb)
	}

	assert.Equal(t, secret.Redacted, fmt.Sprintf("%v", val))
	assert.Equal(t, secret.Redacted, fmt.Sprintf("%#v", val))
	assert.Equal(t, secret.Redacted, fmt.Sprint(val))
	assert.Equal(t, secret.Redacted, val.String())
	assert.Equal(t, secret.Redacted, val.GoString())
}

func TestValue_fmtRedactsInsideStructsAndContainers(t *testing.T) {
	t.Parallel()

	val := secret.Value(raw)
	cfg := config{Name: "svc", Token: val, Ptr: &val}

	for _, verb := range []string{"%v", "%+v", "%#v"} {
		assert.NotContains(t, fmt.Sprintf(verb, cfg), raw, verb)
		assert.NotContains(t, fmt.Sprintf(verb, &cfg), raw, verb)
		assert.NotContains(t, fmt.Sprintf(verb, []secret.Value{val}), raw, verb)
		assert.NotContains(t, fmt.Sprintf(verb, map[string]secret.Value{"k": val}), raw, verb)
	}
}

func TestValue_errorfDoesNotLeak(t *testing.T) {
	t.Parallel()

	err := fmt.Errorf("connect with %v: %w", secret.Value(raw), assert.AnError)

	assert.NotContains(t, err.Error(), raw)
}

func TestValue_jsonRedacts(t *testing.T) {
	t.Parallel()

	val := secret.Value(raw)
	cfg := config{Name: "svc", Token: val, Ptr: &val}

	out, err := json.Marshal(cfg)
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"svc","token":"[REDACTED]","ptr":"[REDACTED]"}`, string(out))

	var indented bytes.Buffer

	out, err = json.Marshal(val)
	require.NoError(t, err)
	require.NoError(t, json.Indent(&indented, out, "", "  "))
	assert.Equal(t, `"[REDACTED]"`, indented.String())
}

func TestValue_marshalText(t *testing.T) {
	t.Parallel()

	out, err := secret.Value(raw).MarshalText()

	require.NoError(t, err)
	assert.Equal(t, secret.Redacted, string(out))
}

func TestValue_slogRedactsInEveryHandler(t *testing.T) {
	t.Parallel()

	val := secret.Value(raw)
	cfg := config{Token: val}

	handlers := map[string]func(*bytes.Buffer) slog.Handler{
		"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	}

	for name, newHandler := range handlers {
		var buf bytes.Buffer

		logger := slog.New(newHandler(&buf))
		logger.Info(
			"start",
			slog.Any("token", val),
			slog.Any("cfg", cfg),
			slog.Group("g", slog.Any("token", val)),
		)

		assert.NotContains(t, buf.String(), raw, name)
		assert.Contains(t, buf.String(), secret.Redacted, name)
	}

	assert.Equal(t, secret.Redacted, val.LogValue().String())
}

func TestValue_revealIsTheOnlyWayOut(t *testing.T) {
	t.Parallel()

	val := secret.Value(raw)

	assert.Equal(t, raw, val.Reveal())
	assert.Equal(t, raw, string(val))
	assert.Empty(t, secret.Value("").Reveal())
}

func TestValue_jsonDecodeKeepsTheContent(t *testing.T) {
	t.Parallel()

	var cfg config

	require.NoError(t, json.Unmarshal([]byte(`{"token":"`+raw+`"}`), &cfg))

	assert.Equal(t, raw, cfg.Token.Reveal())
	assert.NotContains(t, fmt.Sprint(cfg), raw)
}
