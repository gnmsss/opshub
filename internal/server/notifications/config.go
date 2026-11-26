// Package notifications defines disabled notification drafts and independently
// testable adapters. Dispatcher does not expose or register network senders.
package notifications

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrConfig = errors.New("invalid notification configuration")

type Provider struct {
	ID                 string `json:"id"`
	Category           string `json:"category"`
	Status             string `json:"status"`
	Implemented        bool   `json:"implemented"`
	CanEnable          bool   `json:"can_enable"`
	SchemaVersion      int    `json:"schema_version"`
	AdapterImplemented bool   `json:"adapter_implemented"`
}

func Registry() []Provider {
	r := make([]Provider, 0, 7)
	for _, p := range [][2]string{{"smtp", "email"}, {"aliyun_sms", "sms"}, {"tencent_sms", "sms"}, {"wecom", "wecom"}, {"feishu", "feishu"}, {"dingtalk", "dingtalk"}, {"telegram", "telegram"}} {
		r = append(r, Provider{ID: p[0], Category: p[1], Status: "planned", SchemaVersion: 1, AdapterImplemented: p[0] == "smtp" || p[0] == "aliyun_sms" || p[0] == "tencent_sms" || p[0] == "wecom" || p[0] == "feishu" || p[0] == "dingtalk" || p[0] == "telegram"})
	}
	return r
}
func pattern(p, s string) bool { return regexp.MustCompile(p).MatchString(s) }
func bounded(s string, min, max int) bool {
	if len(s) < min || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func key(s string) bool {
	if len(s) < 1 || len(s) > 256 {
		return false
	}
	for _, c := range []byte(s) {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}
func host(s string) bool {
	if len(s) < 1 || len(s) > 253 || strings.ContainsAny(s, "%/\\[] \t\r\n") {
		return false
	}
	if ip, e := netip.ParseAddr(s); e == nil {
		return ip.Zone() == ""
	}
	for _, p := range strings.Split(strings.ToLower(s), ".") {
		if !pattern(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`, p) {
			return false
		}
	}
	return strings.Trim(s, "0123456789.") != ""
}
func address(s string) bool {
	if !bounded(s, 1, 320) || strings.TrimSpace(s) != s {
		return false
	}
	a, e := mail.ParseAddress(s)
	return e == nil && a.Name == "" && a.Address == s
}
func unique(v []string, check func(string) bool) bool {
	if len(v) < 1 || len(v) > 10 {
		return false
	}
	seen := map[string]bool{}
	for _, s := range v {
		if !check(s) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}
func phone(s string) bool { return pattern(`^1[3-9][0-9]{9}$`, s) }

type smtpConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	TLSMode  string   `json:"tls_mode"`
	Username string   `json:"username"`
	Password string   `json:"password"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}
type aliyunConfig struct {
	ID       string            `json:"access_key_id"`
	Secret   string            `json:"access_key_secret"`
	Sign     string            `json:"sign_name"`
	Template string            `json:"template_code"`
	Phones   []string          `json:"phone_numbers"`
	Params   map[string]string `json:"template_params"`
}
type tencentConfig struct {
	ID       string   `json:"secret_id"`
	Secret   string   `json:"secret_key"`
	App      string   `json:"sdk_app_id"`
	Sign     string   `json:"sign_name"`
	Template string   `json:"template_id"`
	Region   string   `json:"region"`
	Phones   []string `json:"phone_numbers"`
	Params   []string `json:"template_params"`
}
type wecomConfig struct {
	Key string `json:"webhook_key"`
}
type feishuConfig struct {
	Token  string `json:"webhook_token"`
	Secret string `json:"signing_secret"`
}
type dingtalkConfig struct {
	Token  string `json:"access_token"`
	Secret string `json:"signing_secret"`
}
type telegramConfig struct {
	Token string `json:"bot_token"`
	Chat  string `json:"chat_id"`
}

// decode rejects duplicate keys too: ambiguous credentials must not depend on
// JSON decoder last-key-wins behavior. Every declared field must be supplied.
func scanJSON(d *json.Decoder, depth int) bool {
	if depth > 16 {
		return false
	}
	t, e := d.Token()
	if e != nil {
		return false
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			name, ok := k.(string)
			if e != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
			if !scanJSON(d, depth+1) {
				return false
			}
		}
		last, e := d.Token()
		return e == nil && last == json.Delim('}')
	case json.Delim('['):
		for d.More() {
			if !scanJSON(d, depth+1) {
				return false
			}
		}
		last, e := d.Token()
		return e == nil && last == json.Delim(']')
	default:
		return t != nil
	}
}
func decode(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > 16384 || !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if !scanJSON(d, 0) || d.Decode(new(any)) != io.EOF {
		return false
	}
	var supplied map[string]json.RawMessage
	if json.Unmarshal(raw, &supplied) != nil || supplied == nil {
		return false
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if strict.Decode(out) != nil {
		return false
	}
	canonical, _ := json.Marshal(out)
	var fields map[string]json.RawMessage
	if json.Unmarshal(canonical, &fields) != nil || len(fields) != len(supplied) {
		return false
	}
	for k := range fields {
		if _, ok := supplied[k]; !ok {
			return false
		}
	}
	return true
}
func ValidateConfig(provider string, raw json.RawMessage) ([]byte, error) {
	var value any
	valid := false
	token := func(s string) bool { return pattern(`^[A-Za-z0-9_-]{1,256}$`, s) }
	switch provider {
	case "smtp":
		var c smtpConfig
		if !decode(raw, &c) {
			return nil, ErrConfig
		}
		valid = host(c.Host) && c.Port >= 1 && c.Port <= 65535 && (c.TLSMode == "implicit" || c.TLSMode == "starttls") && bounded(c.Username, 1, 256) && bounded(c.Password, 1, 1024) && address(c.From) && unique(c.To, address)
		value = c
	case "aliyun_sms":
		var c aliyunConfig
		if !decode(raw, &c) {
			return nil, ErrConfig
		}
		valid = key(c.ID) && key(c.Secret) && bounded(c.Sign, 1, 64) && pattern(`^SMS_[A-Za-z0-9]{1,64}$`, c.Template) && unique(c.Phones, phone) && len(c.Params) <= 10
		for k, v := range c.Params {
			valid = valid && pattern(`^[A-Za-z][A-Za-z0-9_]{0,31}$`, k) && bounded(v, 0, 256)
		}
		value = c
	case "tencent_sms":
		var c tencentConfig
		if !decode(raw, &c) {
			return nil, ErrConfig
		}
		valid = key(c.ID) && key(c.Secret) && bounded(c.Sign, 1, 64) && pattern(`^[0-9]{1,32}$`, c.App) && pattern(`^[0-9]{1,32}$`, c.Template) && (c.Region == "ap-guangzhou" || c.Region == "ap-beijing" || c.Region == "ap-nanjing") && unique(c.Phones, phone) && len(c.Params) <= 10
		for _, v := range c.Params {
			valid = valid && bounded(v, 0, 256)
		}
		value = c
	case "wecom":
		var c wecomConfig
		if !decode(raw, &c) {
			return nil, ErrConfig
		}
		valid = token(c.Key)
		value = c
	case "feishu":
		var c feishuConfig
		if !decode(raw, &c) {
			return nil, ErrConfig
		}
		valid = token(c.Token) && key(c.Secret)
		value = c
	case "dingtalk":
		var c dingtalkConfig
		if !decode(raw, &c) {
			return nil, ErrConfig
		}
		valid = token(c.Token) && key(c.Secret)
		value = c
	case "telegram":
		var c telegramConfig
		if !decode(raw, &c) {
			return nil, ErrConfig
		}
		valid = pattern(`^[0-9]{1,20}:[A-Za-z0-9_-]{1,128}$`, c.Token) && pattern(`^-?[1-9][0-9]{0,19}$`, c.Chat)
		value = c
	default:
		return nil, ErrConfig
	}
	if !valid {
		return nil, ErrConfig
	}
	result, e := json.Marshal(value)
	if e != nil || len(result) > 16384 {
		return nil, ErrConfig
	}
	return result, nil
}
