package daemonctl

// HealthInfo summarizes the running single-daemon wattund process.
type HealthInfo struct {
	Version   string `json:"version"`
	PID       int    `json:"pid"`
	UptimeSec int64  `json:"uptime_sec"`
	Tunnels   int    `json:"tunnels"`
	Running   int    `json:"running"`
	ConfDir   string `json:"conf_dir"`
	RunDir    string `json:"run_dir"`
}

// TunnelStatus describes one tunnel supervised by wattund.
type TunnelStatus struct {
	Name          string `json:"name"`
	State         string `json:"state"` // active, starting, failed, inactive, stopping
	Enabled       bool   `json:"enabled"`
	Uptime        string `json:"uptime"`
	UptimeSec     int64  `json:"uptime_sec"`
	Restarts      int    `json:"restarts"`
	LastError     string `json:"last_error,omitempty"`
	ConfigPath    string `json:"config_path,omitempty"`
	MetricsAddr   string `json:"metrics_addr,omitempty"`
	Carrier       string `json:"carrier,omitempty"`
	Mode          string `json:"mode,omitempty"`
	StartedAtUnix int64  `json:"started_at_unix,omitempty"`
}

// LogsResponse carries the most recent log lines of one supervised tunnel.
type LogsResponse struct {
	Name  string   `json:"name"`
	Lines []string `json:"lines"`
}

// ActionResponse reports the outcome of a control command.
type ActionResponse struct {
	OK      bool   `json:"ok"`
	Name    string `json:"name,omitempty"`
	State   string `json:"state,omitempty"`
	Message string `json:"message,omitempty"`
}

// DaemonAPI is the contract implemented by the wattund Supervisor and served over daemon.sock.
type DaemonAPI interface {
	Health() HealthInfo
	Tunnels() map[string]TunnelStatus
	Start(name string) error
	Stop(name string) error
	Restart(name string) error
	Enable(name string, now bool) error
	Disable(name string, now bool) error
	Reload() error
	Logs(name string, n int) ([]string, error)
}
