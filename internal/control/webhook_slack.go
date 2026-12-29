package control

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Webhooks to Slack: an incoming webhook takes {"text": ...} and
// refuses the Event every other receiver gets.

// slackHost is the one host whose webhooks get a Slack message.
const slackHost = "hooks.slack.com"

func isSlack(rawURL string) bool {
	u, err := url.Parse(rawURL)
	return err == nil && strings.EqualFold(u.Host, slackHost)
}

type slackMessage struct {
	Text string `json:"text"`
}

// slackEscape escapes what Slack gives a meaning to, so that text of others
// can be neither a mention (<!channel>) nor a link (<url|label>).
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// slackMessage says ev in a sentence, with a link to the panel if its
// address is known. Everything but the link is escaped.
func (s *Server) slackMessage(ev *eventJSON, network string) slackMessage {
	text, page := slackSentence(ev), "/"
	if strings.HasPrefix(ev.Type, "access_request.") {
		page = accessPage
	}
	text = slackEscape.Replace("[" + network + "] " + text)
	if u := s.panelURL(page); u != nil {
		text += "\n<" + strings.ReplaceAll(slackEscape.Replace(*u), "|", "%7C") + "|Open relnet>"
	}
	return slackMessage{text}
}

func slackSentence(ev *eventJSON) string {
	if strings.HasPrefix(ev.Type, "access_request.") {
		var q accessRequestJSON
		if err := json.Unmarshal(ev.Data, &q); err == nil {
			return slackRequest(ev.Type, &q)
		}
	}
	if ev.Type == EventWebhookTest {
		return "Test message: this webhook works."
	}
	// Any other event: its type and what it is about. Never its url, which
	// for a webhook is a secret.
	text := strings.NewReplacer(".", " ", "_", " ").Replace(ev.Type)
	var data map[string]any
	_ = json.Unmarshal(ev.Data, &data)
	str := func(k string) string { v, _ := data[k].(string); return v }
	switch {
	case str("name") != "":
		text += ": " + str("name")
	case str("subject") != "" && str("target") != "":
		text += ": " + str("subject") + " to " + str("target")
	case str("id") != "":
		text += ": " + str("id")
	}
	return text
}

func slackRequest(typ string, q *accessRequestJSON) string {
	ports := q.Ports
	if q.Access != nil {
		ports = q.Access.Ports
	}
	var list []string
	for _, p := range ports {
		list = append(list, strconv.Itoa(p))
	}
	what := q.Target + " (port " + strings.Join(list, ", ") + ")"
	by := ""
	if q.DecidedBy != nil {
		by = " by " + *q.DecidedBy
	}
	switch typ {
	case EventAccessRequestCreated:
		return q.Subject + " asks for access to " + what + " for " + q.TTL + ". Reason: " + q.Reason
	case EventAccessRequestApproved:
		text := "Access of " + q.Subject + " to " + what + " approved" + by
		if q.Access != nil {
			text += ", until " + q.Access.ExpiresAt.UTC().Format(time.RFC3339)
		}
		return text + "."
	case EventAccessRequestDenied:
		text := "Access of " + q.Subject + " to " + what + " denied" + by + "."
		if q.DecisionReason != "" {
			text += " Reason: " + q.DecisionReason
		}
		return text
	case EventAccessRequestCancelled:
		return "Request of " + q.Subject + " for " + what + " cancelled" + by + "."
	}
	return "Request of " + q.Subject + " for " + what + " expired: nobody decided."
}
