package bao

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestProcessEnvSecretTag(t *testing.T) {
	type Config struct {
		EmailDomain  string `required:"true"`
		Seskeyid     string `required:"true" secret:"secret/shared/ses#SES_KEY_ID"`
		SesaccessKey string `required:"true" secret:"secret/shared/ses#SES_ACCESS_KEY"`
		Port         int    `secret:"secret/app/x#PORT" envconfig:"app_port"`
	}
	srv := fakeBao(t, map[string]map[string]any{
		"shared/ses": {"SES_KEY_ID": "id-1", "SES_ACCESS_KEY": "key-1"},
		"app/x":      {"PORT": "8080"},
	})
	setup(t, srv.URL)
	t.Setenv("EMAILDOMAIN", "mail.example.com")
	t.Setenv("SESKEYID", "")
	t.Setenv("SESACCESSKEY", "")
	t.Setenv("APP_PORT", "")

	var cf Config
	if err := ProcessEnv(&cf); err != nil {
		t.Fatal(err)
	}
	if cf.EmailDomain != "mail.example.com" || cf.Seskeyid != "id-1" || cf.SesaccessKey != "key-1" || cf.Port != 8080 {
		t.Fatalf("got %+v", cf)
	}
}

func TestProcessEnvLocalUsesEnvironment(t *testing.T) {
	type Config struct {
		Seskeyid string `required:"true" secret:"secret/shared/ses#SES_KEY_ID"`
	}
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("BAO_K8S_TOKEN_PATH", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("SESKEYID", "from-dot-env")

	var cf Config
	if err := ProcessEnv(&cf); err != nil {
		t.Fatal(err)
	}
	if cf.Seskeyid != "from-dot-env" {
		t.Fatalf("Seskeyid = %q, want the local value", cf.Seskeyid)
	}
}

func TestProcessEnvRedactsSecretInError(t *testing.T) {
	type Config struct {
		Port int `secret:"secret/app/x#PORT"`
	}
	srv := fakeBao(t, map[string]map[string]any{"app/x": {"PORT": "s3cr3t-value"}})
	setup(t, srv.URL)
	t.Setenv("PORT", "")

	var cf Config
	err := ProcessEnv(&cf)
	if err == nil {
		t.Fatal("expected a parse error")
	}
	if strings.Contains(err.Error(), "s3cr3t-value") {
		t.Fatalf("secret leaked in error: %v", err)
	}
}

// A secret field that is not required, or has a default, starts without a
// value in OpenBao, like any other field.
func TestProcessEnvOptionalSecret(t *testing.T) {
	type Config struct {
		Present  string `required:"true" secret:"secret/app/opt#PRESENT" envconfig:"OPT_PRESENT"`
		Fallback string `required:"true" default:"fallback" secret:"secret/app/opt#NO_SUCH_KEY" envconfig:"OPT_FALLBACK"`
		Empty    string `secret:"secret/app/opt#ALSO_NO_KEY" envconfig:"OPT_EMPTY"`
		NoSecret string `default:"none" secret:"secret/app/no-such-secret#KEY" envconfig:"OPT_NO_SECRET"`
	}
	srv := fakeBao(t, map[string]map[string]any{"app/opt": {"PRESENT": "here"}})
	setup(t, srv.URL)
	for _, env := range []string{"OPT_PRESENT", "OPT_FALLBACK", "OPT_EMPTY", "OPT_NO_SECRET"} {
		unsetenv(t, env)
	}

	var cf Config
	if err := ProcessEnv(&cf); err != nil {
		t.Fatal(err)
	}
	if cf.Present != "here" || cf.Fallback != "fallback" || cf.Empty != "" || cf.NoSecret != "none" {
		t.Fatalf("got %+v", cf)
	}
}

func TestProcessEnvRequiredSecretMissing(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{"app/opt": {"PRESENT": "here"}})
	setup(t, srv.URL)

	var noKey struct {
		A string `required:"true" secret:"secret/app/opt#NO_SUCH_KEY" envconfig:"REQ_A"`
	}
	if err := ProcessEnv(&noKey); err == nil || !strings.Contains(err.Error(), `no value for key "NO_SUCH_KEY"`) {
		t.Errorf("missing key: got %v", err)
	}
	var noSecret struct {
		A string `required:"true" secret:"secret/app/no-such-secret#KEY" envconfig:"REQ_A"`
	}
	if err := ProcessEnv(&noSecret); err == nil || !strings.Contains(err.Error(), "secret not found") {
		t.Errorf("missing secret: got %v", err)
	}
}

func TestProcessEnvSecretTagOnStruct(t *testing.T) {
	type DB struct{ Password string }
	type Config struct {
		DB DB `secret:"secret/app/x#A"`
	}
	var cf Config
	err := ProcessEnv(&cf)
	if err == nil || !strings.Contains(err.Error(), "field DB is a struct") {
		t.Fatalf("got %v, want an error for the secret tag on a struct", err)
	}
}

func TestProcessEnvSameVariableDifferentSecrets(t *testing.T) {
	type Config struct {
		A string `envconfig:"DUP_TOKEN" secret:"secret/app/x#A"`
		B string `envconfig:"DUP_TOKEN" secret:"secret/app/x#B"`
	}
	srv := fakeBao(t, map[string]map[string]any{"app/x": {"A": "a", "B": "b"}})
	setup(t, srv.URL)
	unsetenv(t, "DUP_TOKEN")

	var cf Config
	err := ProcessEnv(&cf)
	if err == nil || !strings.Contains(err.Error(), "DUP_TOKEN from different secrets") {
		t.Fatalf("got %v, want an error for the variable with two secrets", err)
	}
	if _, ok := os.LookupEnv("DUP_TOKEN"); ok {
		t.Error("DUP_TOKEN was set although the config is wrong")
	}

	// the same reference twice is one secret, not a conflict
	var same struct {
		A string `envconfig:"DUP_TOKEN" secret:"secret/app/x#A"`
		B string `envconfig:"DUP_TOKEN" secret:"secret/app/x#A"`
	}
	if err := ProcessEnv(&same); err != nil || same.A != "a" || same.B != "a" {
		t.Fatalf("got %+v, %v", same, err)
	}
}

func TestProcessEnvListAndObject(t *testing.T) {
	type Config struct {
		Hosts  []string          `secret:"secret/app/list#HOSTS" envconfig:"LIST_HOSTS"`
		Ports  []int             `secret:"secret/app/list#PORTS" envconfig:"LIST_PORTS"`
		Labels map[string]string `secret:"secret/app/list#LABELS" envconfig:"LIST_LABELS"`
		Limits map[string]int    `secret:"secret/app/list#LIMITS" envconfig:"LIST_LIMITS"`
		Text   []string          `secret:"secret/app/list#TEXT" envconfig:"LIST_TEXT"`
		Raw    string            `secret:"secret/app/list#PORTS" envconfig:"LIST_RAW"`
		Bytes  []byte            `secret:"secret/app/list#BYTES" envconfig:"LIST_BYTES"`
		Local  []string          `envconfig:"LIST_LOCAL"`
		Addrs  []string          `envconfig:"LIST_ADDRS"`
	}
	srv := fakeBao(t, map[string]map[string]any{"app/list": {
		// items may hold the separators of the text form
		"HOSTS":  []string{"a,b", "c:d", `e"f`},
		"PORTS":  []int{80, 443},
		"LABELS": map[string]string{"k,1": "v:1", "k2": "v2"},
		"LIMITS": map[string]int{"cpu": 2},
		"TEXT":   "x,y", // the text form still works
		"BYTES":  "[1,2]",
	}})
	setup(t, srv.URL)
	for _, env := range []string{"LIST_HOSTS", "LIST_PORTS", "LIST_LABELS", "LIST_LIMITS", "LIST_TEXT", "LIST_RAW", "LIST_BYTES"} {
		unsetenv(t, env)
	}
	t.Setenv("LIST_LOCAL", ` ["p", "q,r"] `)    // JSON also works without OpenBao
	t.Setenv("LIST_ADDRS", "[::1]:80,[::2]:80") // starts like JSON, is not

	var cf Config
	if err := ProcessEnv(&cf); err != nil {
		t.Fatal(err)
	}
	want := Config{
		Hosts:  []string{"a,b", "c:d", `e"f`},
		Ports:  []int{80, 443},
		Labels: map[string]string{"k,1": "v:1", "k2": "v2"},
		Limits: map[string]int{"cpu": 2},
		Text:   []string{"x", "y"},
		Raw:    "[80,443]", // a string field gets the JSON text, as with LoadEnv
		Bytes:  []byte("[1,2]"),
		Local:  []string{"p", "q,r"},
		Addrs:  []string{"[::1]:80", "[::2]:80"},
	}
	if !reflect.DeepEqual(cf, want) {
		t.Fatalf("got  %+v\nwant %+v", cf, want)
	}
}

// A value of the wrong shape fails, and the error has no value.
func TestProcessEnvListThatDoesNotFit(t *testing.T) {
	srv := fakeBao(t, map[string]map[string]any{"app/bad": {
		"OBJECT": map[string]string{"s3cr3t": "value"},
		"LIST":   []string{"s3cr3t"},
		"WORDS":  []string{"s3cr3t"},
		"PAIRS":  "s3cr3t-without-colon",
	}})
	setup(t, srv.URL)
	unsetenv(t, "BAD_FIELD")

	var object struct {
		F []string `secret:"secret/app/bad#OBJECT" envconfig:"BAD_FIELD"`
	}
	var list struct {
		F map[string]string `secret:"secret/app/bad#LIST" envconfig:"BAD_FIELD"`
	}
	var words struct {
		F []int `secret:"secret/app/bad#WORDS" envconfig:"BAD_FIELD"`
	}
	var pairs struct {
		F map[string]string `secret:"secret/app/bad#PAIRS" envconfig:"BAD_FIELD"`
	}
	for name, spec := range map[string]any{"object": &object, "list": &list, "words": &words, "pairs": &pairs} {
		err := ProcessEnv(spec)
		if err == nil {
			t.Errorf("%s: expected an error", name)
			continue
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: secret leaked in error: %v", name, err)
		}
		if !strings.Contains(err.Error(), "BAD_FIELD") {
			t.Errorf("%s: error does not name the variable: %v", name, err)
		}
	}
}

// Without a secret, the error says what is wrong with the shape.
func TestProcessEnvListShapeError(t *testing.T) {
	var cf struct {
		Hosts  []string          `envconfig:"SHAPE_HOSTS"`
		Labels map[string]string `envconfig:"SHAPE_LABELS"`
	}
	t.Setenv("SHAPE_HOSTS", `{"a":"b"}`)
	t.Setenv("SHAPE_LABELS", `{"a":"b"}`)
	if err := ProcessEnv(&cf); err == nil || !strings.Contains(err.Error(), "is a JSON object, the field needs a list") {
		t.Errorf("object for a slice: got %v", err)
	}
	t.Setenv("SHAPE_HOSTS", "a")
	t.Setenv("SHAPE_LABELS", `["a"]`)
	if err := ProcessEnv(&cf); err == nil || !strings.Contains(err.Error(), "is a JSON list, the field needs an object") {
		t.Errorf("list for a map: got %v", err)
	}
}

// The variable holds a secret, whichever field reads it: a field without
// the secret tag must not put its value in an error either.
func TestProcessEnvRedactsByVariable(t *testing.T) {
	type Config struct {
		A string `envconfig:"REDACT_TOKEN" secret:"secret/app/x#S"`
		B int    `envconfig:"REDACT_TOKEN"`
	}
	srv := fakeBao(t, map[string]map[string]any{"app/x": {"S": "tok-s3cr3t"}})
	setup(t, srv.URL)
	unsetenv(t, "REDACT_TOKEN")

	var cf Config
	err := ProcessEnv(&cf)
	if err == nil {
		t.Fatal("expected a parse error for B")
	}
	if strings.Contains(err.Error(), "tok-s3cr3t") {
		t.Fatalf("secret leaked in error: %v", err)
	}

	// also from another struct, and for a variable LoadEnv has set
	var other struct {
		N int `envconfig:"REDACT_TOKEN"`
		M int `envconfig:"REDACT_LOADED"`
	}
	if err := ProcessEnv(&other); err == nil || strings.Contains(err.Error(), "tok-s3cr3t") {
		t.Fatalf("got %v, want a parse error without the secret", err)
	}
	unsetenv(t, "REDACT_LOADED")
	if err := LoadEnv(context.Background(), map[string]string{"REDACT_LOADED": "secret/app/x#S"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REDACT_TOKEN", "1")
	if err := ProcessEnv(&other); err == nil || strings.Contains(err.Error(), "tok-s3cr3t") {
		t.Fatalf("got %v, want a parse error without the secret", err)
	}
}

// A variable that holds no secret still shows its value in a parse error.
func TestProcessEnvKeepsValueOfPlainVariable(t *testing.T) {
	var cf struct {
		Port int `envconfig:"PLAIN_PORT"`
	}
	t.Setenv("PLAIN_PORT", "not-a-number")
	err := ProcessEnv(&cf)
	if err == nil || !strings.Contains(err.Error(), "not-a-number") {
		t.Fatalf("got %v, want a parse error that quotes the value", err)
	}
}

func TestMustProcess(t *testing.T) {
	type Config struct {
		Token string `required:"true" secret:"secret/app/x#TOKEN" envconfig:"MUST_TOKEN"`
	}
	srv := fakeBao(t, map[string]map[string]any{"app/x": {"TOKEN": "tok-1"}})
	setup(t, srv.URL)
	unsetenv(t, "MUST_TOKEN")

	var cf Config
	MustProcess(&cf)
	if cf.Token != "tok-1" {
		t.Fatalf("Token = %q, want tok-1", cf.Token)
	}

	defer func() {
		if recover() == nil {
			t.Error("expected a panic for a required variable that is not set")
		}
	}()
	var missing struct {
		A string `required:"true" envconfig:"MUST_NOT_SET"`
	}
	unsetenv(t, "MUST_NOT_SET")
	MustProcess(&missing)
}

// unsetenv removes an environment variable for the test and puts it back
// afterwards.
func unsetenv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "") // makes the test restore the variable
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}
