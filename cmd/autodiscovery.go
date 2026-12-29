package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"monitor-agent/dnsresolver"
	"monitor-agent/utils"
)

const (
	autoDiscoveryMaxRetries     = 3
	autoDiscoveryRetryBaseDelay = 2 * time.Second
	autoDiscoveryReRegCooldown  = 60 * time.Second
)

var (
	autoDiscoveryMu       sync.Mutex
	lastAutoDiscoveryTime time.Time
)

// AutoDiscoveryConfig 自动发现配置结构体
type AutoDiscoveryConfig struct {
	UUID     string `json:"uuid"`
	Token    string `json:"token"`
	Endpoint string `json:"endpoint,omitempty"`
}

// RegisterRequest 注册请求结构体
type RegisterRequest struct {
	Key       string `json:"key"`
	Name      string `json:"name,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
}

// RegisterResponse 注册响应结构体
type RegisterResponse struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Data    struct {
		UUID   string `json:"uuid"`
		Token  string `json:"token"`
		Reused bool   `json:"reused,omitempty"`
	} `json:"data"`
}

func normalizeEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	endpoint = strings.TrimRight(endpoint, "/")
	if converted, err := utils.ConvertIDNToASCII(endpoint); err == nil {
		return converted
	} else {
		log.Printf("Warning: Failed to convert IDN to ASCII: %v", err)
		return endpoint
	}
}

func getMachineID() string {
	candidates := []string{
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
	}
	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		id := strings.TrimSpace(string(data))
		if id != "" {
			return id
		}
	}
	return ""
}

// getAutoDiscoveryFilePath 获取自动发现配置文件路径
func getAutoDiscoveryFilePath() string {
	// 获取程序运行目录
	execPath, err := os.Executable()
	if err != nil {
		log.Println("Failed to get executable path:", err)
		return "auto-discovery.json"
	}
	execDir := filepath.Dir(execPath)
	return filepath.Join(execDir, "auto-discovery.json")
}

// loadAutoDiscoveryConfig 加载自动发现配置
func loadAutoDiscoveryConfig() (*AutoDiscoveryConfig, error) {
	configPath := getAutoDiscoveryFilePath()

	// 检查文件是否存在
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil, nil // 文件不存在，返回nil
	}

	// 读取文件内容
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read auto-discovery config: %v", err)
	}

	// 解析JSON
	var config AutoDiscoveryConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse auto-discovery config: %v", err)
	}

	return &config, nil
}

// saveAutoDiscoveryConfig 保存自动发现配置
func saveAutoDiscoveryConfig(config *AutoDiscoveryConfig) error {
	configPath := getAutoDiscoveryFilePath()

	// 序列化为JSON
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal auto-discovery config: %v", err)
	}

	// 使用 0600 权限写入文件，防止同机其他用户读取 token
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write auto-discovery config: %v", err)
	}

	log.Printf("Auto-discovery config saved to: %s", configPath)
	return nil
}

// registerWithAutoDiscovery 使用自动发现key注册（带重试）
func registerWithAutoDiscovery() error {
	autoDiscoveryMu.Lock()
	defer autoDiscoveryMu.Unlock()

	endpoint := normalizeEndpoint(flags.Endpoint)
	if endpoint == "" {
		return fmt.Errorf("auto-discovery endpoint is empty")
	}

	hostname, _ := os.Hostname()
	machineID := getMachineID()

	requestData := RegisterRequest{
		Key:       strings.TrimSpace(flags.AutoDiscoveryKey),
		Name:      hostname,
		MachineID: machineID,
	}

	jsonData, err := json.Marshal(requestData)
	if err != nil {
		return fmt.Errorf("failed to marshal register request: %v", err)
	}

	registerURL := fmt.Sprintf("%s/api/clients/register?name=%s", endpoint, url.QueryEscape(hostname))
	client := dnsresolver.GetHTTPClientWithPreference(30*time.Second, flags.PreferIPVersion)

	var lastErr error
	for attempt := 1; attempt <= autoDiscoveryMaxRetries; attempt++ {
		if attempt > 1 {
			delay := autoDiscoveryRetryBaseDelay * time.Duration(1<<(attempt-2))
			log.Printf("Retrying auto-discovery registration (%d/%d) in %s...", attempt, autoDiscoveryMaxRetries, delay)
			time.Sleep(delay)
		}

		req, err := http.NewRequest("POST", registerURL, bytes.NewBuffer(jsonData))
		if err != nil {
			lastErr = fmt.Errorf("failed to create register request: %v", err)
			continue
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", strings.TrimSpace(flags.AutoDiscoveryKey)))

		if flags.CFAccessClientID != "" && flags.CFAccessClientSecret != "" {
			req.Header.Set("CF-Access-Client-Id", flags.CFAccessClientID)
			req.Header.Set("CF-Access-Client-Secret", flags.CFAccessClientSecret)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("failed to send register request: %v", err)
			continue
		}

		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("failed to read register response: %v", readErr)
			continue
		}

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("register request failed with status %d: %s", resp.StatusCode, string(body))
			// 403 说明密钥错误，无需无意义重试
			if resp.StatusCode == http.StatusForbidden {
				return lastErr
			}
			continue
		}

		var registerResp RegisterResponse
		if err := json.Unmarshal(body, &registerResp); err != nil {
			lastErr = fmt.Errorf("failed to parse register response: %v", err)
			continue
		}

		if registerResp.Status != "success" {
			return fmt.Errorf("register request failed: %s", registerResp.Message)
		}
		if registerResp.Data.UUID == "" || registerResp.Data.Token == "" {
			return fmt.Errorf("register response missing uuid or token")
		}

		config := &AutoDiscoveryConfig{
			UUID:     registerResp.Data.UUID,
			Token:    registerResp.Data.Token,
			Endpoint: endpoint,
		}

		if err := saveAutoDiscoveryConfig(config); err != nil {
			return fmt.Errorf("failed to save auto-discovery config: %v", err)
		}

		flags.Token = registerResp.Data.Token
		lastAutoDiscoveryTime = time.Now()
		if registerResp.Data.Reused {
			log.Printf("Reused existing auto-discovery client. UUID: %s", registerResp.Data.UUID)
		} else {
			log.Printf("Successfully registered with auto-discovery. UUID: %s", registerResp.Data.UUID)
		}
		return nil
	}

	return lastErr
}

// reRegisterWithAutoDiscovery 在收到 401/403 鉴权失败时限频重新注册
func reRegisterWithAutoDiscovery(statusCode int) bool {
	if strings.TrimSpace(flags.AutoDiscoveryKey) == "" || strings.TrimSpace(flags.Endpoint) == "" {
		return false
	}
	autoDiscoveryMu.Lock()
	if !lastAutoDiscoveryTime.IsZero() && time.Since(lastAutoDiscoveryTime) < autoDiscoveryReRegCooldown {
		autoDiscoveryMu.Unlock()
		return false
	}
	lastAutoDiscoveryTime = time.Now()
	autoDiscoveryMu.Unlock()

	log.Printf("WebSocket auth failed with HTTP %d; attempting auto-discovery re-registration...", statusCode)
	if err := registerWithAutoDiscovery(); err != nil {
		log.Printf("Auto-discovery re-registration failed: %v", err)
		return false
	}
	return true
}

// handleAutoDiscovery 处理自动发现逻辑
func handleAutoDiscovery() error {
	endpoint := normalizeEndpoint(flags.Endpoint)

	// 尝试加载现有配置
	config, err := loadAutoDiscoveryConfig()
	if err != nil {
		log.Printf("Failed to load auto-discovery config: %v", err)
		// 继续尝试注册
	}

	if config != nil && strings.TrimSpace(config.Token) != "" && strings.TrimSpace(config.UUID) != "" {
		// 若记录了 endpoint 且与当前配置不一致，重新向新中心服务器注册
		if config.Endpoint == "" || normalizeEndpoint(config.Endpoint) == endpoint {
			flags.Token = config.Token
			log.Printf("Using existing auto-discovery token for UUID: %s", config.UUID)
			return nil
		}
		log.Printf("Auto-discovery endpoint changed (%s -> %s), re-registering...", config.Endpoint, endpoint)
	}

	// 配置文件不存在、损坏或中心地址变更，进行注册
	log.Println("Auto-discovery config not found or invalid, registering with server...")
	return registerWithAutoDiscovery()
}
