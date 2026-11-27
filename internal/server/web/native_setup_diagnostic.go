package web

// NativeSetupDiagnostic describes acknowledged steps, not current remote state.
// It contains no remote output, file content, or original error payload.
// No step here has a compare-and-swap rollback primitive.
type NativeSetupDiagnostic struct {
	PreflightReason         string                    `json:"preflight_reason,omitempty"`
	Reapplication           *NativeSetupReapplication `json:"reapplication,omitempty"`
	SchemaVersion           int                       `json:"schema_version"`
	Stage                   string                    `json:"stage"`
	Outcome                 string                    `json:"outcome"`
	Directories             string                    `json:"directories"`
	CommonConfig            string                    `json:"common_config"`
	Validation              string                    `json:"validation"`
	EnvironmentSave         string                    `json:"environment_save"`
	commonOwnershipConflict bool
}

func newNativeSetupDiagnostic(stage string) *NativeSetupDiagnostic {
	return &NativeSetupDiagnostic{SchemaVersion: 1, Stage: stage, Outcome: "not_started", Directories: "not_attempted", CommonConfig: "not_attempted", Validation: "not_attempted", EnvironmentSave: "not_attempted"}
}
func (d *NativeSetupDiagnostic) Error() string {
	if d.commonOwnershipConflict {
		return ErrSiteConfigOwnership.Error()
	}
	if d.Reapplication != nil {
		return "本机 Nginx 环境已保存，但网站重应用或末尾加载未完成；部分网站可能已加载，失败步骤的修改或恢复结果未确认，请人工核查。"
	}
	if d.Outcome == "not_started" {
		if label := map[string]string{"binary_missing": "指定 Nginx 可执行文件不存在", "binary_permission_denied": "Agent 用户无权执行指定 Nginx 文件", "config_permission_denied": "Agent 用户无权读取主配置文件", "invalid_path": "路径格式无效", "binary_unavailable": "指定 Nginx 不可执行，或命令执行未确认", "config_missing": "未找到该 Nginx 的主配置文件", "config_unreadable": "主配置文件读取失败，可能存在权限或通信问题", "include_missing": "主配置未包含指定站点目录的 include 指令"}[d.PreflightReason]; label != "" {
			return label + "；本次尚未派发环境修改。"
		}
		return "本机 Nginx 环境前置检查未完成，本次尚未派发环境修改。"
	}
	return "本机 Nginx 环境设置未完成，可能已有修改；未自动恢复或重试，请人工核查。"
}

// Counts describe calls acknowledged during this setup, not present remote state.
type NativeSetupReapplication struct {
	Total        *int   `json:"total"`
	Attempted    int    `json:"attempted"`
	Acknowledged int    `json:"acknowledged"`
	FailedSiteID string `json:"failed_site_id"`
	FinalReload  string `json:"final_reload"`
}
