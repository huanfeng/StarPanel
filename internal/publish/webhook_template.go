package publish

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type webhookValues struct {
	endpoint netip.AddrPort
	update   Update
}

var sampleWebhookValues = webhookValues{
	endpoint: netip.MustParseAddrPort("198.51.100.1:12345"),
	update: Update{
		RuleID: "sample-id", RuleName: "sample-name", Transport: "tcp", Event: "tcp_mapping_observed",
	},
}

func (v webhookValues) token(name string) (string, bool) {
	switch name {
	case "ip":
		return v.endpoint.Addr().String(), true
	case "port":
		return strconv.Itoa(int(v.endpoint.Port())), true
	case "address":
		return v.endpoint.String(), true
	case "rule_id":
		return v.update.RuleID, true
	case "rule_name":
		return v.update.RuleName, true
	case "protocol":
		return v.update.Transport, true
	case "event":
		return v.update.Event, true
	case "domain":
		return v.update.Domain, true
	case "ip_version":
		return v.update.IPVersion, true
	default:
		return "", false
	}
}

type webhookTemplateMode uint8

const (
	webhookText webhookTemplateMode = iota
	webhookURL
	webhookJSON
)

func (v webhookValues) URL(template string) string {
	return v.render(template, webhookURL)
}

func (v webhookValues) text(template string) string {
	return v.render(template, webhookText)
}

func (v webhookValues) body(template string) string {
	if json.Valid([]byte(sampleWebhookValues.render(template, webhookJSON))) {
		return v.render(template, webhookJSON)
	}
	return v.text(template)
}

func (v webhookValues) render(template string, mode webhookTemplateMode) string {
	if !strings.Contains(template, "#{") {
		return template
	}
	authorityEnd := len(template)
	const (
		authorityStart = len("https://")
		maxTokenLength = len("ip_version")
	)
	if mode == webhookURL && len(template) >= authorityStart {
		if sep := strings.IndexAny(template[authorityStart:], "/?"); sep >= 0 {
			authorityEnd = authorityStart + sep
		}
	}
	var result strings.Builder
	result.Grow(len(template))
	inString, escaped := false, false
	for i := 0; i < len(template); {
		ch := template[i]
		if ch == '#' && strings.HasPrefix(template[i:], "#{") {
			end := strings.IndexByte(template[i+2:min(len(template), i+3+maxTokenLength)], '}')
			if end >= 0 {
				end += i + 2
				name := template[i+2 : end]
				if value, found := v.token(name); found {
					switch mode {
					case webhookJSON:
						if inString || name != "port" {
							quoted, _ := json.Marshal(value)
							if inString {
								quoted = quoted[1 : len(quoted)-1]
							}
							value = string(quoted)
						}
					case webhookURL:
						inAuthority := i >= authorityStart && i < authorityEnd
						switch name {
						case "ip":
							if inAuthority && v.endpoint.Addr().Is6() && template[i-1] != '[' {
								value = "[" + value + "]"
							}
						case "port", "address":
							// Endpoint components contain no query delimiters.
						default:
							// Percent-encode metadata as a single path or query
							// component. In particular, don't let rule names create
							// keys, alter the path, or start a fragment.
							value = strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
						}
					}
					result.WriteString(value)
					escaped = false
					i = end + 1
					continue
				}
			}
		}
		result.WriteByte(ch)
		if mode == webhookJSON {
			switch {
			case escaped:
				escaped = false
			case inString && ch == '\\':
				escaped = true
			case ch == '"':
				inString = !inString
			}
		}
		i++
	}
	return result.String()
}

func normalizeWebhookBody(body string) string {
	const escapedScheme = "https\\://"
	if !strings.Contains(body, escapedScheme) || json.Valid([]byte(sampleWebhookValues.body(body))) {
		return body
	}
	normalized := strings.ReplaceAll(body, escapedScheme, "https://")
	// Repair the Markdown escape only when it turns the supplied text into JSON.
	if json.Valid([]byte(sampleWebhookValues.body(normalized))) {
		return normalized
	}
	return body
}
