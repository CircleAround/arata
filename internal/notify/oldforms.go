package notify

import (
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

// oldSlackKeys は、受けなくした slack の項目と、消した後に書く行 (ADR 0188)。
var oldSlackKeys = map[string]string{
	"webhook_env":        "remove this line (even if it is empty) and write `bot_token_env: <environment variable name>` and `channel: <channel ID>`; the Incoming Webhook method is gone",
	"urgent_webhook_env": "remove this line (even if it is empty); for a separate urgent destination write `urgent_channel: <channel ID>`",
	"details":            "remove this line; details always go to the thread of the first message (the one-message form `inline` is gone)",
}

// oldForms は、受けなくした書き方の行があれば、消す行と書く行を添えた誤りを、当たった数だけ返す。YAML として読めないものは、後の読み込みが誤りにする。
// 決定 (ADR 0188): 値が空や null でも、行があれば誤りにする。黙って既定の動きに落とさない。値は出さない (秘密を貼った誤りのため)。
func oldForms(body []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	var errs []error
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "slack" || root.Content[i+1].Kind != yaml.MappingNode {
			continue
		}
		slack := root.Content[i+1]
		for j := 0; j+1 < len(slack.Content); j += 2 {
			if hint, ok := oldSlackKeys[slack.Content[j].Value]; ok {
				errs = append(errs, fmt.Errorf("line %d: slack.%s is no longer read: %s (ADR 0188)", slack.Content[j].Line, slack.Content[j].Value, hint))
			}
		}
	}
	return errors.Join(errs...)
}
