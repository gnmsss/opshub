package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var validFixtures = map[string]string{
	"smtp":        `{"host":"mail.example.test","port":465,"tls_mode":"implicit","username":"synthetic","password":"synthetic","from":"a@example.test","to":["b@example.test"]}`,
	"aliyun_sms":  `{"access_key_id":"synthetic","access_key_secret":"synthetic","sign_name":"测试","template_code":"SMS_123","phone_numbers":["13800000000"],"template_params":{}}`,
	"tencent_sms": `{"secret_id":"synthetic","secret_key":"synthetic","sdk_app_id":"123","sign_name":"测试","template_id":"456","region":"ap-guangzhou","phone_numbers":["13800000000"],"template_params":[]}`,
	"wecom":       `{"webhook_key":"synthetic"}`,
	"feishu":      `{"webhook_token":"synthetic","signing_secret":"synthetic"}`,
	"dingtalk":    `{"access_token":"synthetic","signing_secret":"synthetic"}`,
	"telegram":    `{"bot_token":"123:synthetic","chat_id":"-99999999999999999999"}`,
}

func TestDraftConfigCanonicalAndStrict(t *testing.T) {
	for provider, raw := range validFixtures {
		t.Run(provider, func(t *testing.T) {
			canonical, e := ValidateConfig(provider, []byte(raw))
			if e != nil {
				t.Fatal(e)
			}
			again, e := ValidateConfig(provider, canonical)
			if e != nil || !bytes.Equal(canonical, again) {
				t.Fatal("not canonical")
			}
			for _, bad := range []string{raw + ` {}`, strings.TrimSuffix(raw, "}") + `,"unknown":true}`, `null`, `[]`} {
				if _, e = ValidateConfig(provider, []byte(bad)); e == nil {
					t.Fatal("invalid accepted")
				}
			}
		})
	}
}
func TestDraftConfigRejectsDuplicatesAndBounds(t *testing.T) {
	cases := [][2]string{{"wecom", `{"webhook_key":"a","webhook_key":"b"}`}, {"aliyun_sms", strings.Replace(validFixtures["aliyun_sms"], `"template_params":{}`, `"template_params":{"code":"a","code":"b"}`, 1)}, {"smtp", strings.Replace(validFixtures["smtp"], `"b@example.test"`, `"b@example.test","b@example.test"`, 1)}, {"smtp", strings.Replace(validFixtures["smtp"], `mail.example.test`, `https://mail.example.test`, 1)}, {"smtp", strings.Replace(validFixtures["smtp"], `465`, `65536`, 1)}, {"smtp", strings.Replace(validFixtures["smtp"], `"implicit"`, `"none"`, 1)}, {"feishu", `{"webhook_token":"x","signing_secret":""}`}, {"telegram", `{"bot_token":"123:x","chat_id":"0"}`}, {"tencent_sms", strings.Replace(validFixtures["tencent_sms"], `[]`, `null`, 1)}, {"wecom", `{"webhook_key":"` + strings.Repeat("x", 257) + `"}`}, {"wecom", `{"webhook_key":"x","WEBHOOK_KEY":"y"}`}}
	for _, v := range cases {
		if _, e := ValidateConfig(v[0], json.RawMessage(v[1])); e == nil {
			t.Fatal("accepted bad", v[0])
		}
	}
}
func TestRegistryImmutablePlanned(t *testing.T) {
	r := Registry()
	if len(r) != 7 {
		t.Fatal(len(r))
	}
	for _, p := range r {
		if p.Status != "planned" || p.Implemented || p.CanEnable || p.SchemaVersion != 1 || p.AdapterImplemented != (p.ID == "smtp" || p.ID == "aliyun_sms" || p.ID == "tencent_sms" || p.ID == "wecom" || p.ID == "feishu" || p.ID == "dingtalk" || p.ID == "telegram") {
			t.Fatal(p)
		}
		result, e := (Dispatcher{}).Send(context.Background(), Message{Provider: p.ID})
		if e != ErrUnavailable || result.State != NotAttempted {
			t.Fatal(result, e)
		}
	}
	r[0].Status = "ready"
	if Registry()[0].Status != "planned" {
		t.Fatal("shared registry state")
	}
}

type fakeSender struct {
	calls int
	fn    func(context.Context) (Result, error)
}

func (f *fakeSender) Send(ctx context.Context, _ Message) (Result, error) {
	f.calls++
	return f.fn(ctx)
}
func TestOneAttemptNoRetryAndCooperativeDeadline(t *testing.T) {
	f := &fakeSender{fn: func(context.Context) (Result, error) { return Result{Delivered}, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, _ := OneAttempt(ctx, f, Message{}, time.Second); r.State != NotAttempted || f.calls != 0 {
		t.Fatal(r, f.calls)
	}
	if r, e := OneAttempt(context.Background(), f, Message{}, time.Second); r.State != Delivered || e != nil || f.calls != 1 {
		t.Fatal(r, e)
	}
	f.fn = func(ctx context.Context) (Result, error) { <-ctx.Done(); return Result{Delivered}, ctx.Err() }
	if r, _ := OneAttempt(context.Background(), f, Message{}, time.Millisecond); r.State != Unknown || f.calls != 2 {
		t.Fatal(r, f.calls)
	}
	f.fn = func(context.Context) (Result, error) { return Result{}, errors.New("synthetic") }
	if r, _ := OneAttempt(context.Background(), f, Message{}, time.Second); r.State != Unknown || f.calls != 3 {
		t.Fatal(r, f.calls)
	}
}

func TestOneAttemptNeverReturnsProviderSecrets(t *testing.T) {
	for _, state := range []string{NotAttempted, Rejected, Unknown, Accepted, Delivered, "invalid"} {
		f := &fakeSender{fn: func(context.Context) (Result, error) {
			return Result{state}, errors.New("https://example.invalid/?token=synthetic-secret recipient=private")
		}}
		r, err := OneAttempt(context.Background(), f, Message{}, time.Second)
		if err != ErrAttempt || strings.Contains(err.Error(), "synthetic-secret") || f.calls != 1 {
			t.Fatal("unsafe error or retry", r, err)
		}
		if (state == Accepted || state == Delivered || state == "invalid") && r.State != Unknown {
			t.Fatal("ambiguous result accepted", r)
		}
	}
}

func TestOneAttemptAcceptedIsNotDelivered(t *testing.T) {
	f := &fakeSender{fn: func(context.Context) (Result, error) { return Result{Accepted}, nil }}
	r, err := OneAttempt(context.Background(), f, Message{Provider: "aliyun_sms"}, time.Second)
	if err != nil || r.State != Accepted || r.State == Delivered || f.calls != 1 {
		t.Fatal(r, err, f.calls)
	}
}

// Cross-checks the synthetic browser save vector against the actual
// encoding/json canonical output. Plain request bytes remain below the cap.
func TestAliyunDraftCanonicalJSONBoundary(t *testing.T) {
	for _, extra := range []int{0, 1} {
		params := make(map[string]string, 10)
		var phones []string
		for i := range 10 {
			digit := string(rune('0' + i))
			params[strings.Repeat("p", 31)+digit] = strings.Repeat("&", 256)
			phones = append(phones, "1380000000"+digit)
		}
		config := aliyunConfig{ID: strings.Repeat("A", 120), Secret: strings.Repeat("S", 137+extra),
			Sign: strings.Repeat("n", 64), Template: "SMS_" + strings.Repeat("T", 64),
			Phones: phones, Params: params}
		var unescaped bytes.Buffer
		writer := json.NewEncoder(&unescaped)
		writer.SetEscapeHTML(false)
		if err := writer.Encode(config); err != nil {
			t.Fatal(err)
		}
		raw := bytes.TrimSuffix(unescaped.Bytes(), []byte("\n"))
		if len(raw) != 3584+extra {
			t.Fatal("unexpected raw fixture length")
		}
		canonical, err := json.Marshal(config)
		if err != nil || len(canonical) != 16384+extra {
			t.Fatal("unexpected canonical fixture length")
		}
		got, err := ValidateConfig("aliyun_sms", raw)
		if extra == 0 {
			if err != nil || !bytes.Equal(got, canonical) {
				t.Fatal("exact canonical limit must remain valid")
			}
		} else if !errors.Is(err, ErrConfig) || got != nil {
			t.Fatal("over-limit canonical bytes escaped validation")
		}
	}
}
