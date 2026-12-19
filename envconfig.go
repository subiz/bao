// This file is derived from github.com/kelseyhightower/envconfig v1.4.0
// (MIT License, Copyright (c) 2013 Kelsey Hightower, see LICENSE.envconfig).
// It no longer follows envconfig: it keeps what ProcessEnv needs, and
// nothing in it is exported.

package bao

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// errInvalidSpec says that the config is of the wrong type.
var errInvalidSpec = errors.New("bao: the config must be a pointer to a struct")

var gatherRegexp = regexp.MustCompile("([^A-Z]+|[A-Z]+[^A-Z]+|[A-Z]+)")
var acronymRegexp = regexp.MustCompile("([A-Z]+)([A-Z][^A-Z]+)")

// A parseError says that the value of an environment variable cannot be
// converted to the type of a struct field. For a variable that holds a
// secret, Value and Err do not hold the value.
type parseError struct {
	KeyName   string
	FieldName string
	TypeName  string
	Value     string
	Err       error
}

func (e *parseError) Error() string {
	return fmt.Sprintf("bao: field %s: cannot use the value of %s, '%s', as type %s: %s", e.FieldName, e.KeyName, e.Value, e.TypeName, e.Err)
}

func (e *parseError) Unwrap() error { return e.Err }

// A field whose type has one of these methods decodes its own text. So
// does an encoding.TextUnmarshaler or encoding.BinaryUnmarshaler.
type (
	decoder interface{ Decode(value string) error }
	setter  interface{ Set(value string) error } // any flag.Value
)

// varInfo maintains information about the configuration variable
type varInfo struct {
	Name  string
	Alt   string
	Key   string
	Field reflect.Value
	Tags  reflect.StructTag
}

// gatherInfo gathers information about the fields of spec, a pointer to a
// struct. prefix is put in front of the variable names: it is empty for
// the config itself and the outer field's name for a nested struct.
func gatherInfo(prefix string, spec any) ([]varInfo, error) {
	s := reflect.ValueOf(spec)

	if s.Kind() != reflect.Ptr {
		return nil, errInvalidSpec
	}
	s = s.Elem()
	if s.Kind() != reflect.Struct {
		return nil, errInvalidSpec
	}
	typeOfSpec := s.Type()

	// over allocate an info array, we will extend if needed later
	infos := make([]varInfo, 0, s.NumField())
	for i := 0; i < s.NumField(); i++ {
		f := s.Field(i)
		ftype := typeOfSpec.Field(i)
		if !f.CanSet() || isTrue(ftype.Tag.Get("ignored")) {
			continue
		}

		for f.Kind() == reflect.Ptr {
			if f.IsNil() {
				if f.Type().Elem().Kind() != reflect.Struct {
					// nil pointer to a non-struct: leave it alone
					break
				}
				// nil pointer to struct: create a zero instance
				f.Set(reflect.New(f.Type().Elem()))
			}
			f = f.Elem()
		}

		// Capture information about the config variable
		info := varInfo{
			Name:  ftype.Name,
			Field: f,
			Tags:  ftype.Tag,
			Alt:   strings.ToUpper(ftype.Tag.Get("envconfig")),
		}

		// Default to the field name as the env var name (will be upcased)
		info.Key = info.Name

		// Best effort to un-pick camel casing as separate words
		if isTrue(ftype.Tag.Get("split_words")) {
			words := gatherRegexp.FindAllStringSubmatch(ftype.Name, -1)
			if len(words) > 0 {
				var name []string
				for _, words := range words {
					if m := acronymRegexp.FindStringSubmatch(words[0]); len(m) == 3 {
						name = append(name, m[1], m[2])
					} else {
						name = append(name, words[0])
					}
				}

				info.Key = strings.Join(name, "_")
			}
		}
		if info.Alt != "" {
			info.Key = info.Alt
		}
		if prefix != "" {
			info.Key = fmt.Sprintf("%s_%s", prefix, info.Key)
		}
		info.Key = strings.ToUpper(info.Key)
		infos = append(infos, info)

		if f.Kind() == reflect.Struct && !decodesItself(f) {
			if ftype.Tag.Get("secret") != "" {
				// the struct's own tags are dropped below: fail
				// instead of silently loading nothing
				return nil, fmt.Errorf("bao: field %s is a struct, so its secret tag has no effect: tag the fields inside it", ftype.Name)
			}
			innerPrefix := prefix
			if !ftype.Anonymous {
				innerPrefix = info.Key
			}

			embeddedInfos, err := gatherInfo(innerPrefix, f.Addr().Interface())
			if err != nil {
				return nil, err
			}
			infos = append(infos[:len(infos)-1], embeddedInfos...)
		}
	}
	return infos, nil
}

// processEnv fills the fields of infos from environment variables.
func processEnv(infos []varInfo) error {
	for _, info := range infos {
		// a variable that is set to nothing counts as set
		name := info.Key
		value, ok := os.LookupEnv(info.Key)
		if !ok && info.Alt != "" {
			name = info.Alt
			value, ok = os.LookupEnv(info.Alt)
		}

		def := info.Tags.Get("default")
		if def != "" && !ok {
			value = def
		}

		if !ok && def == "" {
			if isTrue(info.Tags.Get("required")) {
				key := info.Key
				if info.Alt != "" {
					key = info.Alt
				}
				return fmt.Errorf("bao: required environment variable %s is not set", key)
			}
			continue
		}

		err := processField(value, info.Field)
		if err != nil {
			if info.Tags.Get("secret") != "" || (ok && isSecretEnv(name)) {
				// never put a secret in an error message, also not
				// through the conversion error, which quotes the value.
				// The variable decides, not only this field's tag: a
				// field without the tag can read a variable that
				// another field or LoadEnv filled from OpenBao.
				value = "<redacted>"
				err = errors.New("the secret value has the wrong format")
			}
			return &parseError{
				KeyName:   info.Key,
				FieldName: info.Name,
				TypeName:  info.Field.Type().String(),
				Value:     value,
				Err:       err,
			}
		}
	}

	return nil
}

func processField(value string, field reflect.Value) error {
	typ := field.Type()

	// Decode comes before Set
	if d := decoderFrom(field); d != nil {
		return d.Decode(value)
	}
	if s := setterFrom(field); s != nil {
		return s.Set(value)
	}

	if t := textUnmarshaler(field); t != nil {
		return t.UnmarshalText([]byte(value))
	}

	if b := binaryUnmarshaler(field); b != nil {
		return b.UnmarshalBinary([]byte(value))
	}

	if typ.Kind() == reflect.Ptr {
		typ = typ.Elem()
		if field.IsNil() {
			field.Set(reflect.New(typ))
		}
		field = field.Elem()
	}

	switch typ.Kind() {
	case reflect.String:
		field.SetString(value)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		var (
			val int64
			err error
		)
		if field.Kind() == reflect.Int64 && typ.PkgPath() == "time" && typ.Name() == "Duration" {
			var d time.Duration
			d, err = time.ParseDuration(value)
			val = int64(d)
		} else {
			val, err = strconv.ParseInt(value, 0, typ.Bits())
		}
		if err != nil {
			return err
		}

		field.SetInt(val)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		val, err := strconv.ParseUint(value, 0, typ.Bits())
		if err != nil {
			return err
		}
		field.SetUint(val)
	case reflect.Bool:
		val, err := strconv.ParseBool(value)
		if err != nil {
			return err
		}
		field.SetBool(val)
	case reflect.Float32, reflect.Float64:
		val, err := strconv.ParseFloat(value, typ.Bits())
		if err != nil {
			return err
		}
		field.SetFloat(val)
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.Uint8 {
			// bytes: the text as it is
			field.Set(reflect.ValueOf([]byte(value)).Convert(typ))
			return nil
		}
		items, err := listItems(value)
		if err != nil {
			return err
		}
		sl := reflect.MakeSlice(typ, len(items), len(items))
		for i, item := range items {
			if err := processField(item, sl.Index(i)); err != nil {
				return err
			}
		}
		field.Set(sl)
	case reflect.Map:
		items, err := mapItems(value)
		if err != nil {
			return err
		}
		mp := reflect.MakeMap(typ)
		for _, item := range items {
			k := reflect.New(typ.Key()).Elem()
			if err := processField(item[0], k); err != nil {
				return err
			}
			v := reflect.New(typ.Elem()).Elem()
			if err := processField(item[1], v); err != nil {
				return err
			}
			mp.SetMapIndex(k, v)
		}
		field.Set(mp)
	}

	return nil
}

// listItems splits the text of a slice field into the texts of its items.
// The text is a JSON list (["a","b"]) or items separated by commas (a,b).
// Only in a JSON list can an item contain a comma.
func listItems(value string) ([]string, error) {
	v := strings.TrimSpace(value)
	switch {
	case v == "":
		return nil, nil
	case strings.HasPrefix(v, "["):
		var list []json.RawMessage
		if json.Unmarshal([]byte(v), &list) == nil {
			items := make([]string, len(list))
			for i, item := range list {
				items[i] = jsonText(item)
			}
			return items, nil
		}
		// not JSON, such as [::1]:80,[::2]:80
	case strings.HasPrefix(v, "{") && json.Valid([]byte(v)):
		return nil, errors.New("the value is a JSON object, the field needs a list")
	}
	return strings.Split(value, ","), nil
}

// mapItems splits the text of a map field into the texts of its keys and
// values. The text is a JSON object ({"k1":"v1"}) or pairs separated by
// commas (k1:v1,k2:v2). Only in a JSON object can a key or a value contain
// a comma or a colon.
func mapItems(value string) ([][2]string, error) {
	v := strings.TrimSpace(value)
	switch {
	case v == "":
		return nil, nil
	case strings.HasPrefix(v, "{"):
		var object map[string]json.RawMessage
		if json.Unmarshal([]byte(v), &object) == nil {
			items := make([][2]string, 0, len(object))
			for k, item := range object {
				items = append(items, [2]string{k, jsonText(item)})
			}
			// a stable order, so a wrong value gives the same error each time
			sort.Slice(items, func(i, j int) bool { return items[i][0] < items[j][0] })
			return items, nil
		}
	case strings.HasPrefix(v, "[") && json.Valid([]byte(v)):
		return nil, errors.New("the value is a JSON list, the field needs an object")
	}
	pairs := strings.Split(value, ",")
	items := make([][2]string, len(pairs))
	for i, pair := range pairs {
		kv := strings.Split(pair, ":")
		if len(kv) != 2 {
			return nil, fmt.Errorf("invalid map item: %q", pair)
		}
		items[i] = [2]string{kv[0], kv[1]}
	}
	return items, nil
}

// jsonText returns the text of one item of a JSON list or object, for
// processField: a string without its quotes, any other value (a number, a
// list, ...) as its JSON text.
func jsonText(item json.RawMessage) string {
	var s string
	if json.Unmarshal(item, &s) == nil {
		return s
	}
	return string(item)
}

// decodesItself reports whether the type of field decodes its own text.
func decodesItself(field reflect.Value) bool {
	return decoderFrom(field) != nil || setterFrom(field) != nil || textUnmarshaler(field) != nil || binaryUnmarshaler(field) != nil
}

func interfaceFrom(field reflect.Value, fn func(any, *bool)) {
	// it may be impossible for a struct field to fail this check
	if !field.CanInterface() {
		return
	}
	var ok bool
	fn(field.Interface(), &ok)
	if !ok && field.CanAddr() {
		fn(field.Addr().Interface(), &ok)
	}
}

func decoderFrom(field reflect.Value) (d decoder) {
	interfaceFrom(field, func(v any, ok *bool) { d, *ok = v.(decoder) })
	return d
}

func setterFrom(field reflect.Value) (s setter) {
	interfaceFrom(field, func(v any, ok *bool) { s, *ok = v.(setter) })
	return s
}

func textUnmarshaler(field reflect.Value) (t encoding.TextUnmarshaler) {
	interfaceFrom(field, func(v any, ok *bool) { t, *ok = v.(encoding.TextUnmarshaler) })
	return t
}

func binaryUnmarshaler(field reflect.Value) (b encoding.BinaryUnmarshaler) {
	interfaceFrom(field, func(v any, ok *bool) { b, *ok = v.(encoding.BinaryUnmarshaler) })
	return b
}

func isTrue(s string) bool {
	b, _ := strconv.ParseBool(s)
	return b
}
