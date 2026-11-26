package notifications

import (
	"encoding/json"
	"os"
	"testing"
)

// The browser's local check runs the exact same synthetic cases; none of
// these constructors ever invoke Send. SMTP's allowlist is hypothetical here.
func TestLocalDraftReadinessConstructorParity(t *testing.T) {
	raw, err := os.ReadFile("testdata/draft_readiness.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		Name, Provider, Reason string
		Config                 json.RawMessage
	}
	if json.Unmarshal(raw, &entries) != nil || len(entries) < 20 {
		t.Fatal("local synthetic parity cases missing")
	}
	makeSMTP := func(b json.RawMessage) (Sender, error) {
		return NewSMTP(b, SMTPPolicy{AllowedHosts: []string{"smtp.example.invalid"}})
	}
	factories := map[string]func(json.RawMessage) (Sender, error){
		"smtp": makeSMTP, "aliyun_sms": NewAliyunSMS, "tencent_sms": NewTencentSMS, "wecom": NewWeComBot,
		"feishu": NewFeishuBot, "dingtalk": NewDingTalkBot, "telegram": NewTelegramBot,
	}
	covered := map[string]bool{}
	for _, c := range entries {
		t.Run(c.Name, func(t *testing.T) {
			makeSender, ok := factories[c.Provider]
			if !ok {
				t.Fatal("unknown fixture provider")
			}
			sender, err := makeSender(c.Config)
			if c.Reason == "syntax_only" {
				if err != nil || sender == nil {
					t.Fatal("locally supported synthetic draft rejected by constructor")
				}
				covered[c.Provider] = true
			} else if err == nil || sender != nil {
				t.Fatal("synthetic correction case accepted by constructor")
			}
		})
	}
	if len(covered) != len(factories) {
		t.Fatal("missing a synthetic positive provider fixture")
	}
}
