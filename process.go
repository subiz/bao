package bao

import (
	"context"
	"fmt"
)

// ProcessEnv fills spec, a pointer to a config struct, from environment
// variables. Fields tagged `secret` are first loaded from OpenBao into
// their environment variable (see LoadEnv), so in Kubernetes they come
// from OpenBao and in a local run from the local environment.
//
//	type Config struct {
//		EmailDomain string `required:"true"`
//		SesKeyID    string `required:"true" secret:"secret/shared/ses#SES_KEY_ID"`
//		Retries     int    `default:"3"`
//	}
//	var cf Config
//	if err := bao.ProcessEnv(&cf); err != nil {
//		panic(err)
//	}
//
// A field reads the variable named after it in upper case (EmailDomain
// reads EMAILDOMAIN). The field of a nested struct has the outer field's
// name in front (DB.Host reads DB_HOST); an embedded struct adds nothing.
// Tags:
//
//	envconfig:"NAME"         read the variable NAME
//	split_words:"true"       EmailDomain reads EMAIL_DOMAIN
//	required:"true"          fail when the variable is not set
//	default:"value"          the value when the variable is not set
//	ignored:"true"           leave the field alone
//	secret:"mount/path#key"  load the variable from OpenBao first
//
// A field is a string, a bool, a number, a time.Duration ("5s"), a type
// that implements encoding.TextUnmarshaler, a slice ("a,b" or the JSON
// list ["a","b"]), a map ("k1:v1,k2:v2" or the JSON object {"k1":"v1"}),
// or a pointer to one of these. A list or an object stored in OpenBao
// fills a slice or a map field.
//
// OpenBao must have a value only for a `secret` field that is `required`
// and has no `default`. For another field, a secret or a key that does not
// exist leaves the variable as it is. The `secret` tag is an error on a
// field that is itself a struct, and when two fields load one variable
// from different secrets.
//
// An error never contains the value of a secret.
func ProcessEnv(spec any) error {
	return ProcessEnvContext(context.Background(), spec)
}

// MustProcess is ProcessEnv, but panics when it fails: a service must not
// start without its config.
//
//	var cf Config
//	bao.MustProcess(&cf)
func MustProcess(spec any) {
	if err := ProcessEnv(spec); err != nil {
		panic(err)
	}
}

// ProcessEnvContext is ProcessEnv with a context for the calls to OpenBao.
func ProcessEnvContext(ctx context.Context, spec any) error {
	infos, err := gatherInfo("", spec)
	if err != nil {
		return err
	}
	wants := map[string]want{}
	tags := map[string]string{}
	for _, info := range infos {
		tag := info.Tags.Get("secret")
		if tag == "" {
			continue
		}
		r, err := parseRef(tag)
		if err != nil {
			return fmt.Errorf("bao: %s: %w", info.Key, err)
		}
		w := want{
			ref:      r,
			optional: !isTrue(info.Tags.Get("required")) || info.Tags.Get("default") != "",
		}
		if old, ok := wants[info.Key]; ok {
			if old.ref != r {
				return fmt.Errorf("bao: two fields load %s from different secrets (%s and %s); "+
					"give one of them another name with the envconfig tag", info.Key, tags[info.Key], tag)
			}
			// the same secret for two fields: required if either needs it
			w.optional = w.optional && old.optional
		}
		wants[info.Key] = w
		tags[info.Key] = tag
		// also in a local run, where the value comes from the environment
		markSecretEnv(info.Key)
	}
	if err := loadEnv(ctx, wants); err != nil {
		return err
	}
	return processEnv(infos)
}
