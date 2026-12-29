package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

type accountLimitSetting struct {
	current string
	legacy  string
}

var accountLimitSettings = []accountLimitSetting{
	{current: "account-limits.claude", legacy: "claude-account-limit"},
	{current: "account-limits.gpt", legacy: "gpt-account-limit"},
	{current: "account-limits.gemini", legacy: "gemini-account-limit"},
}

func validateAccountLimitConfig(root *yaml.Node) error {
	if root == nil {
		return nil
	}
	for _, setting := range accountLimitSettings {
		node := yamlPath(root, setting.legacy)
		if node == nil {
			continue
		}
		invalid := node.Kind != yaml.ScalarNode || node.ShortTag() != "!!int"
		var value int
		if !invalid {
			if errDecode := node.Decode(&value); errDecode != nil {
				invalid = true
			}
		}
		if invalid || value < 0 {
			return fmt.Errorf("invalid %s (%s): must be a non-negative integer", setting.current, setting.legacy)
		}
	}
	return nil
}
