package corelib

import "encoding/json"

// Settings 是 C++ 侧保存的本地配置。
type Settings struct {
	LocalMode             bool       `json:"local_mode"`
	PersonalID            string     `json:"personal_id"`
	DisabledCerts         []string   `json:"disabled_certs"`
	CustomTSA             []TSAEntry `json:"custom_tsa"`
	Server                string     `json:"server"`
	APIKey                string     `json:"api_key"`
	TSAName               string     `json:"tsa_name"`
	TSAURL                string     `json:"tsa_url"`
	TSAProxy              bool       `json:"tsa_proxy"`
	TSACustomTime         string     `json:"tsa_custom_time"`
	Algorithms            []string   `json:"algorithms"`
	Timestamp             bool       `json:"timestamp"`
	Backup                bool       `json:"backup"`
	SidebarCollapsed      bool       `json:"sidebar_collapsed"`
	SkipSigned            bool       `json:"skip_signed"`
	Detached              bool       `json:"detached"`
	DetachP7s             bool       `json:"detach_p7s"`
	DetachSig             bool       `json:"detach_sig"`
	DetachCat             bool       `json:"detach_cat"`
	DriverCross           bool       `json:"driver_cross"`
	IgnoreUsage           bool       `json:"ignore_usage"`
	AllowExpiredSelection bool       `json:"allow_expired_selection"`
	RememberPassword      bool       `json:"remember_password"`
	SavedPassword         string     `json:"saved_password"`
	Lang                  string     `json:"lang"`
	Theme                 string     `json:"theme"`
	ThemePreset           string     `json:"theme_preset"`
	FontFamily            string     `json:"font_family"`
	TransparentMode       bool       `json:"transparent_mode"`
	BackgroundImage       string     `json:"background_image"`
	Username              string     `json:"username"`
	KeyName               string     `json:"key_name"`
	SessionToken          string     `json:"session_token"`
	SessionExpires        int64      `json:"session_expires"`
}

type UserQuota struct {
	DailyQuota int `json:"daily_quota"`
	DailyUsed  int `json:"daily_used"`
	TotalQuota int `json:"total_quota"`
	TotalUsed  int `json:"total_used"`
}

type TSAProbe struct {
	Active bool   `json:"active"`
	OK     bool   `json:"ok"`
	MS     int    `json:"ms"`
	URL    string `json:"url"`
	Error  string `json:"error"`
}

type Status struct {
	Code string `json:"code"`
	Text string `json:"text"`
	OK   int    `json:"ok"`
	Fail int    `json:"fail"`
}

type Note struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type TSAEntry struct {
	AllowTime bool   `json:"allow_time"`
	Name      string `json:"name"`
	URL       string `json:"url"`
}

type KeyItem struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Prefix             string   `json:"prefix"`
	CredentialID       string   `json:"credentialId"`
	CredentialLabel    string   `json:"credentialLabel"`
	Usage              string   `json:"usage"`
	Usages             []string `json:"usages"`
	Enabled            bool     `json:"enabled"`
	Quota              int      `json:"quota"`
	TotalQuota         int      `json:"total_quota"`
	UsedToday          int      `json:"used_today"`
	TotalSigns         int      `json:"total_signs"`
	CreatedAt          int64    `json:"created_at"`
	Local              bool     `json:"local"`
	Orphan             bool     `json:"orphan"`
	CredentialAssigned bool     `json:"credentialAssigned"`
	Active             bool     `json:"active"`
}

type CredentialItem struct {
	ID         string   `json:"id"`
	Label      string   `json:"label"`
	Email      string   `json:"email"`
	Kind       string   `json:"kind"`
	Usage      string   `json:"usage"`
	Usages     []string `json:"usages"`
	DailyQuota int      `json:"daily_quota"`
	TotalQuota int      `json:"total_quota"`
	UsedToday  int      `json:"used_today"`
	UsedTotal  int      `json:"used_total"`
}

type FileItem struct {
	Path         string   `json:"path"`
	Name         string   `json:"name"`
	Dir          string   `json:"dir"`
	Size         float64  `json:"size"`
	SizeText     string   `json:"size_text"`
	State        int      `json:"state"`
	Error        string   `json:"error"`
	Verified     bool     `json:"verified"`
	VerifyOK     bool     `json:"verify_ok"`
	VerifyNote   string   `json:"verify_note"`
	Digests      []string `json:"digests"`
	CrossSigned  bool     `json:"cross_signed"`
	HasSignature bool     `json:"has_signature"`
}

type State struct {
	Page                 string           `json:"page"`
	Settings             Settings         `json:"settings"`
	SystemLang           string           `json:"system_lang"`
	SystemDark           bool             `json:"system_dark"`
	Busy                 bool             `json:"busy"`
	Status               Status           `json:"status"`
	KeysNote             Note             `json:"keys_note"`
	Error                *ErrorInfo       `json:"error"`
	HasSession           bool             `json:"has_session"`
	CaptchaID            string           `json:"login_captcha_id"`
	CaptchaSVG           string           `json:"login_captcha_svg"`
	KeysSynced           bool             `json:"keys_synced"`
	CredIndex            int              `json:"cred_index"`
	Quota                UserQuota        `json:"quota"`
	TSAProbe             TSAProbe         `json:"tsa_probe"`
	DriverCrossChecked   bool             `json:"driver_cross_checked"`
	DriverCrossSupported bool             `json:"driver_cross_supported"`
	DriverCrossCA        string           `json:"driver_cross_ca"`
	BuiltinTSA           []TSAEntry       `json:"builtin_tsa"`
	Keys                 []KeyItem        `json:"keys"`
	Credentials          []CredentialItem `json:"credentials"`
	LocalCount           int              `json:"local_count"`
	Files                []FileItem       `json:"files"`
	Logs                 []string         `json:"logs"`
	History              []HistoryItem    `json:"history"`
}

type HistoryItem struct {
	ID      string   `json:"id"`
	At      int64    `json:"at"`
	Title   string   `json:"title"`
	OK      int      `json:"ok"`
	Fail    int      `json:"fail"`
	Running bool     `json:"running"`
	Lines   []string `json:"lines"`
}

type Event struct {
	Type      string `json:"type"`
	Code      string `json:"code"`
	Text      string `json:"text"`
	OK        bool   `json:"ok"`
	OKCount   int    `json:"okCount"`
	FailCount int    `json:"failCount"`
	Kind      string `json:"kind"`
	Plaintext string `json:"plaintext"`
	KeyName   string `json:"key_name"`
}

type snapshotEnvelope struct {
	Events []Event `json:"events"`
	State  State   `json:"state"`
}

// Poll 读取最新状态与事件队列。
func Poll() (State, []Event, error) {
	text, err := snapshotRaw()
	if err != nil {
		return State{}, nil, err
	}
	var env snapshotEnvelope
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		return State{}, nil, err
	}
	if env.State.Files == nil {
		env.State.Files = []FileItem{}
	}
	if env.State.Keys == nil {
		env.State.Keys = []KeyItem{}
	}
	if env.State.Credentials == nil {
		env.State.Credentials = []CredentialItem{}
	}
	if env.State.BuiltinTSA == nil {
		env.State.BuiltinTSA = []TSAEntry{}
	}
	if env.State.Settings.Algorithms == nil {
		env.State.Settings.Algorithms = []string{}
	}
	if env.State.History == nil {
		env.State.History = []HistoryItem{}
	}
	return env.State, env.Events, nil
}

// HashInfo 是文件详情里按摘要算法算出的 Authenticode 哈希。
type HashInfo struct {
	Algo    string `json:"algo"`
	Display string `json:"display"`
	Hex     string `json:"hex"`
}

// SignatureInfo 是文件详情里的一条签名。
type SignatureInfo struct {
	Digest             string `json:"digest"`
	Display            string `json:"display"`
	Nested             bool   `json:"nested"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	Serial             string `json:"serial"`
	NotBefore          string `json:"not_before"`
	NotAfter           string `json:"not_after"`
	Fingerprint        string `json:"fingerprint"`
	Timestamped        bool   `json:"timestamped"`
}

// Details 是 file.details 的结果。
type Details struct {
	OK           bool            `json:"ok"`
	Path         string          `json:"path"`
	Name         string          `json:"name"`
	Size         float64         `json:"size"`
	SizeText     string          `json:"size_text"`
	State        int             `json:"state"`
	Error        string          `json:"error"`
	Verified     bool            `json:"verified"`
	VerifyOK     bool            `json:"verify_ok"`
	VerifyNote   string          `json:"verify_note"`
	Digests      []string        `json:"digests"`
	CrossSigned  bool            `json:"cross_signed"`
	HasSignature bool            `json:"has_signature"`
	Hashes       []HashInfo      `json:"hashes"`
	Signatures   []SignatureInfo `json:"signatures"`
}

// FileDetails 读取文件详情（含签名哈希与证书信息）。
func FileDetails(index int) (Details, error) {
	text, err := CommandRaw("file.details", map[string]any{"index": index})
	if err != nil {
		return Details{}, err
	}
	var details Details
	if err := json.Unmarshal([]byte(text), &details); err != nil {
		return Details{}, err
	}
	return details, nil
}
