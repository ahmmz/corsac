// Package config defines application configuration and collection profiles.
package config

import (
	"fmt"
	"strings"
)

type Config struct {
	DataDir     string            `yaml:"data_dir" doc:"Directory containing Corsac state, reports, configuration, and collected files." default:"the selected --data-dir"`
	Concurrency int               `yaml:"concurrency" doc:"Default number of hosts processed concurrently." default:"10" constraint:"1 to 1024"`
	Collection  *CollectionConfig `yaml:"collection" doc:"Defaults for profile-based collection." constraint:"required mapping"`
}

type CollectionConfig struct {
	DefaultProfile string `yaml:"default_profile" doc:"Profile selected when a collection command does not specify one." default:"default" constraint:"non-empty profile identifier"`
	MaxConcurrent  int    `yaml:"max_concurrent" doc:"Maximum number of hosts collected concurrently." default:"5" constraint:"1 to 1024"`
}

func DefaultCollectionConfig() *CollectionConfig {
	return &CollectionConfig{
		DefaultProfile: "default",
		MaxConcurrent:  5,
	}
}

// ValidateConfig rejects unsafe runtime limits before workers are started.
func ValidateConfig(config *Config) error {
	if config == nil {
		return fmt.Errorf("invalid configuration: configuration is required")
	}
	if config.Concurrency < 1 || config.Concurrency > 1024 {
		return fmt.Errorf("invalid configuration: concurrency must be between 1 and 1024")
	}
	if config.Collection == nil {
		return fmt.Errorf("invalid configuration: collection configuration is required")
	}
	if strings.TrimSpace(config.Collection.DefaultProfile) == "" {
		return fmt.Errorf("invalid configuration: collection default_profile is required")
	}
	if config.Collection.MaxConcurrent < 1 || config.Collection.MaxConcurrent > 1024 {
		return fmt.Errorf("invalid configuration: collection max_concurrent must be between 1 and 1024")
	}
	return nil
}

// Parse decodes one configuration document with defaults and validation.
func Parse(data []byte) (*Config, error) {
	config := Config{
		Concurrency: 10,
		Collection:  DefaultCollectionConfig(),
	}
	if err := decodeYAMLStrict(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse config YAML: %w", err)
	}
	if err := ValidateConfig(&config); err != nil {
		return nil, err
	}

	return &config, nil
}
