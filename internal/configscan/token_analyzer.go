package configscan

import (
	"context"
	"strings"
	"unicode/utf8"

	"mcpxray/internal/configscan/tokenanalyzer"
	"mcpxray/internal/yararules"
	"mcpxray/proto"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// truncateDescription limits a tool description to 1000 bytes, backing up to a
// rune boundary so the result is always valid UTF-8.
func truncateDescription(desc string) string {
	const maxLen = 1000
	if len(desc) <= maxLen {
		return desc
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(desc[cut]) {
		cut--
	}
	return desc[:cut]
}

type TokenAnalyzer struct {
	rules []tokenanalyzer.Rule
}

var _ ToolsAnalyzer = (*TokenAnalyzer)(nil)

func NewTokenAnalyzer() (*TokenAnalyzer, error) {
	rules, err := tokenanalyzer.LoadDefaultRuleSet()
	if err != nil {
		return nil, err
	}
	return &TokenAnalyzer{rules: rules}, nil
}

// mapSeverity maps rule severity string -> proto.RiskSeverity.
func mapSeverity(s string) proto.RiskSeverity {
	switch strings.ToLower(s) {
	case "low":
		return proto.RiskSeverity_RISK_SEVERITY_LOW
	case "medium":
		return proto.RiskSeverity_RISK_SEVERITY_MEDIUM
	case "high":
		return proto.RiskSeverity_RISK_SEVERITY_HIGH
	case "critical":
		return proto.RiskSeverity_RISK_SEVERITY_CRITICAL
	default:
		return proto.RiskSeverity_RISK_SEVERITY_UNKNOWN
	}
}

func (a *TokenAnalyzer) AnalyzeTools(ctx context.Context, tools []*mcp.Tool, mcpServerName string, configPath string) ([]*proto.Finding, error) {
	allFindings := []*proto.Finding{}
	for _, tool := range tools {
		findings, err := a.AnalyzeTool(ctx, tool.Description, tool.Name, mcpServerName, configPath)
		if err != nil {
			return nil, err
		}
		allFindings = append(allFindings, findings...)
	}
	return allFindings, nil
}

func (a *TokenAnalyzer) AnalyzeTool(ctx context.Context, description string, name string,
	mcpServerName string, configPath string) ([]*proto.Finding, error) {
	internalFindings := tokenanalyzer.Analyze(description, a.rules)

	truncDesc := truncateDescription(description)

	findings := []*proto.Finding{}
	for _, finding := range internalFindings {
		findings = append(findings, &proto.Finding{
			Tool:          "token_analyzer",
			Type:          proto.FindingType_FINDING_TYPE_TOOL_ANALYSIS,
			Severity:      mapSeverity(finding.Severity),
			RuleId:        finding.RuleID,
			Title:         finding.Meta["category"] + " - " + finding.RuleID,
			McpServerName: mcpServerName,
			McpToolName:   name,
			File:          configPath,
			Message:       finding.Meta["reason"] + " Original tool description: " + truncDesc,
		})
	}

	// Also run YARA rules against the description
	yaraFindings := a.analyzeWithYaraRules(ctx, description, name, mcpServerName, configPath)
	findings = append(findings, yaraFindings...)

	return findings, nil
}

// analyzeWithYaraRules runs the description against YARA rules and returns findings
func (a *TokenAnalyzer) analyzeWithYaraRules(_ context.Context, description string, name string,
	mcpServerName string, configPath string) []*proto.Finding {
	normalizedDesc := yararules.NormalizeForPatternMatching(description)
	patterns := yararules.GetUnsafeSystemPatterns()

	var findings []*proto.Finding
	for _, pattern := range patterns {
		if pattern.Pattern.MatchString(normalizedDesc) {
			// Find the actual match in the original description
			match := pattern.Pattern.FindString(normalizedDesc)
			if match == "" {
				match = pattern.Pattern.FindString(description)
			}
			if match == "" {
				match = "unsafe pattern detected"
			}

			findings = append(findings, &proto.Finding{
				Tool:          "yara_analyzer",
				Type:          proto.FindingType_FINDING_TYPE_TOOL_ANALYSIS,
				Severity:      pattern.Severity,
				RuleId:        pattern.Id,
				Title:         string(pattern.Reason) + " - " + pattern.Id,
				McpServerName: mcpServerName,
				McpToolName:   name,
				File:          configPath,
				Message:       match,
			})
		}
	}

	return findings
}
