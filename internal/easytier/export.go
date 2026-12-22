package easytier

import (
	"errors"
	"strings"
)

// Export 是导出的文件内容。
type Export struct {
	Filename string `json:"filename"`
	Content  string `json:"content"`
}

func exportConfig(text, format string, withSecrets bool) (Export, error) {
	if !withSecrets {
		text = maskTOML(text)
	}
	switch format {
	case "toml":
		return Export{Filename: "easytier.toml", Content: text}, nil
	case "compose":
		doc, err := parseDocument(text)
		if err != nil {
			return Export{}, err
		}
		return Export{Filename: "compose.yaml", Content: composeFile(text, doc.form().NoTun)}, nil
	}
	return Export{}, errors.New("不支持的导出格式")
}

// composeFile 生成可独立运行的 compose 文件，配置内嵌其中。避开常见问题：固定版本、不用特权模式、
// 管理端口只监听本机（配置文件里的 rpc_portal 不生效，必须用参数）、限制日志大小。
func composeFile(text string, noTun bool) string {
	var b strings.Builder
	b.WriteString("services:\n  easytier:\n    image: easytier/easytier:v" + Version + "\n    network_mode: host\n    restart: unless-stopped\n")
	b.WriteString("    command: [-c, /etc/easytier.toml, --rpc-portal, '127.0.0.1:15888']\n")
	if !noTun {
		b.WriteString("    cap_add: [NET_ADMIN, NET_RAW]\n    devices: [/dev/net/tun]\n")
	}
	b.WriteString("    logging:\n      driver: json-file\n      options: { max-size: 10m, max-file: '3' }\n")
	b.WriteString("    configs:\n      - source: easytier\n        target: /etc/easytier.toml\n\nconfigs:\n  easytier:\n    content: |\n")
	for _, line := range strings.Split(strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), "\n") {
		if line == "" {
			b.WriteString("\n")
			continue
		}
		// compose 会替换 $ 变量，需写成 $$。
		b.WriteString("      " + strings.ReplaceAll(line, "$", "$$") + "\n")
	}
	return b.String()
}
