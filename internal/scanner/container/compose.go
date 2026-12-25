package container

import (
	"fmt"
	"strings"

	"github.com/AzizGharbi07/secgate/internal/model"
	"github.com/AzizGharbi07/secgate/internal/redact"
	"github.com/AzizGharbi07/secgate/internal/scanner/secrets"
	"gopkg.in/yaml.v3"
)

var dangerousCaps = map[string]bool{
	"ALL":        true,
	"SYS_ADMIN":  true,
	"NET_ADMIN":  true,
	"SYS_PTRACE": true,
	"SYS_MODULE": true,
}

var sensitivePorts = map[string]bool{
	"3306":  true, // MySQL
	"5432":  true, // PostgreSQL
	"6379":  true, // Redis
	"9092":  true, // Kafka
	"27017": true, // MongoDB
}

var composeDevPasswords = map[string]bool{
	"postgres":           true,
	"password":           true,
	"dev":                true,
	"dev_password":       true,
	"change_me":          true,
	"change-me":          true,
	"change-me-local":    true,
	"changeme":           true,
	"smard_dev_password": true,
	"smard_ro_password":  true,
	"agent_ops_password": true,
	"rag_dev_password":   true,
	"change_me_admin":    true,
}

// ScanCompose parses Docker Compose YAML using yaml.Node to retain exact source line numbers.
func (s *Scanner) ScanCompose(relPath string, content []byte) []model.Finding {
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil
	}
	lines := strings.Split(string(content), "\n")
	ignored := func(line int, ruleID string) bool {
		if line >= 1 && line <= len(lines) && isContainerIgnored(lines[line-1], ruleID) {
			return true
		}
		if line >= 2 && line <= len(lines) && isContainerIgnored(lines[line-2], ruleID) {
			return true
		}
		return false
	}

	root := &doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil
	}

	servicesNode := mapGet(root, "services")
	if servicesNode == nil || servicesNode.Kind != yaml.MappingNode {
		return nil
	}

	var findings []model.Finding
	for i := 0; i+1 < len(servicesNode.Content); i += 2 {
		svcName := servicesNode.Content[i].Value
		svcLine := servicesNode.Content[i].Line
		svcNode := servicesNode.Content[i+1]
		if svcNode.Kind != yaml.MappingNode {
			continue
		}

		// CMP-001: privileged: true
		if priv := mapGet(svcNode, "privileged"); priv != nil && strings.EqualFold(priv.Value, "true") {
			if !s.AllowRules["CMP-001"] && !ignored(priv.Line, "CMP-001") {
				findings = append(findings, containerFinding("CMP-001", relPath, priv.Line, "privileged: true",
					fmt.Sprintf("Service %q enables privileged mode", svcName)))
			}
		}

		// CMP-002: docker socket mount
		if vols := mapGet(svcNode, "volumes"); vols != nil && vols.Kind == yaml.SequenceNode {
			for _, item := range vols.Content {
				val := item.Value
				if item.Kind == yaml.MappingNode {
					if src := mapGet(item, "source"); src != nil {
						val = src.Value
					}
				}
				if strings.Contains(val, "docker.sock") && !s.AllowRules["CMP-002"] && !ignored(item.Line, "CMP-002") {
					findings = append(findings, containerFinding("CMP-002", relPath, item.Line, val,
						fmt.Sprintf("Service %q mounts the Docker socket", svcName)))
				}
			}
		}

		// CMP-003: host namespace sharing
		for _, field := range []string{"network_mode", "pid", "ipc"} {
			if node := mapGet(svcNode, field); node != nil && strings.EqualFold(node.Value, "host") {
				if !s.AllowRules["CMP-003"] && !ignored(node.Line, "CMP-003") {
					findings = append(findings, containerFinding("CMP-003", relPath, node.Line, fmt.Sprintf("%s: host", field),
						fmt.Sprintf("Service %q shares host namespace via %s: host", svcName, field)))
				}
			}
		}

		// CMP-004: dangerous capabilities
		if caps := mapGet(svcNode, "cap_add"); caps != nil && caps.Kind == yaml.SequenceNode {
			for _, c := range caps.Content {
				capName := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(c.Value), "CAP_"))
				if dangerousCaps[capName] && !s.AllowRules["CMP-004"] && !ignored(c.Line, "CMP-004") {
					findings = append(findings, containerFinding("CMP-004", relPath, c.Line, "cap_add: "+c.Value,
						fmt.Sprintf("Service %q adds dangerous Linux capability %s", svcName, c.Value)))
				}
			}
		}

		// CMP-005: unpinned image
		if img := mapGet(svcNode, "image"); img != nil {
			if isUnpinnedImage(img.Value, map[string]bool{}) && !s.AllowRules["CMP-005"] && !ignored(img.Line, "CMP-005") {
				findings = append(findings, containerFinding("CMP-005", relPath, img.Line, "image: "+img.Value,
					fmt.Sprintf("Service %q uses unpinned image %q", svcName, img.Value)))
			}
		}

		// CMP-006: hardcoded secret in environment
		if env := mapGet(svcNode, "environment"); env != nil && !s.AllowRules["CMP-006"] {
			findings = append(findings, scanComposeEnv(relPath, svcName, env, ignored)...)
		}

		// CMP-007: sensitive ports published without loopback binding
		if ports := mapGet(svcNode, "ports"); ports != nil && ports.Kind == yaml.SequenceNode {
			for _, p := range ports.Content {
				if p.Kind != yaml.ScalarNode {
					continue
				}
				if port, exposed := isAllInterfaceSensitivePort(p.Value); exposed && !s.AllowRules["CMP-007"] && !ignored(p.Line, "CMP-007") {
					findings = append(findings, containerFinding("CMP-007", relPath, p.Line, p.Value,
						fmt.Sprintf("Service %q publishes sensitive port %s on all network interfaces", svcName, port)))
				}
			}
		}

		// CMP-008: missing no-new-privileges on custom build services
		if build := mapGet(svcNode, "build"); build != nil && !s.AllowRules["CMP-008"] && !ignored(svcLine, "CMP-008") {
			if !hasNoNewPrivileges(mapGet(svcNode, "security_opt")) {
				findings = append(findings, containerFinding("CMP-008", relPath, svcLine, svcName+":",
					fmt.Sprintf("Custom-built service %q is missing security_opt: [no-new-privileges:true]", svcName)))
			}
		}
	}

	return findings
}

func scanComposeEnv(relPath, svcName string, envNode *yaml.Node, ignored func(int, string) bool) []model.Finding {
	var out []model.Finding
	check := func(key, val string, line int) {
		if !reSecretKey.MatchString(key) || val == "" || ignored(line, "CMP-006") {
			return
		}
		if secrets.IsPlaceholder(val) || composeDevPasswords[strings.ToLower(val)] {
			return
		}
		if strings.Contains(strings.ToLower(key), "password_file") || strings.Contains(strings.ToLower(key), "secret_file") {
			return
		}
		masked := redact.MaskSecret(val)
		out = append(out, containerFinding("CMP-006", relPath, line, fmt.Sprintf("%s: %s", key, masked),
			fmt.Sprintf("Service %q embeds hardcoded secret in %s: %s", svcName, key, masked)))
	}

	switch envNode.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(envNode.Content); i += 2 {
			check(envNode.Content[i].Value, envNode.Content[i+1].Value, envNode.Content[i].Line)
		}
	case yaml.SequenceNode:
		for _, item := range envNode.Content {
			idx := strings.IndexByte(item.Value, '=')
			if idx <= 0 {
				continue
			}
			check(strings.TrimSpace(item.Value[:idx]), strings.TrimSpace(item.Value[idx+1:]), item.Line)
		}
	}
	return out
}

func isAllInterfaceSensitivePort(spec string) (string, bool) {
	cleaned := strings.TrimSpace(strings.Trim(spec, `"'`))
	// Ignore templated ports like "${POSTGRES_PORT:-5432}:5432" if loopback bound
	if strings.HasPrefix(cleaned, "127.0.0.1:") || strings.HasPrefix(cleaned, "[::1]:") {
		return "", false
	}
	parts := strings.Split(cleaned, ":")
	if len(parts) < 2 {
		return "", false
	}
	containerPort := strings.SplitN(parts[len(parts)-1], "/", 2)[0]
	if sensitivePorts[containerPort] {
		return containerPort, true
	}
	return "", false
}

func hasNoNewPrivileges(optNode *yaml.Node) bool {
	if optNode == nil || optNode.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range optNode.Content {
		normalized := strings.ReplaceAll(strings.ToLower(item.Value), " ", "")
		if normalized == "no-new-privileges:true" {
			return true
		}
	}
	return false
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
