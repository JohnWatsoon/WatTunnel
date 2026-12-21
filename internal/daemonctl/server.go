package daemonctl

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// NewHandler builds the HTTP handler served over daemon.sock.
func NewHandler(api DaemonAPI) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, ActionResponse{Message: "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, api.Health())
	})
	mux.HandleFunc("/v1/tunnels", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, ActionResponse{Message: "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, api.Tunnels())
	})
	mux.HandleFunc("/v1/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, ActionResponse{Message: "method not allowed"})
			return
		}
		if err := api.Reload(); err != nil {
			writeJSON(w, http.StatusInternalServerError, ActionResponse{Message: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, ActionResponse{OK: true, Message: "reloaded"})
	})
	mux.HandleFunc("/v1/logs/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, ActionResponse{Message: "method not allowed"})
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/v1/logs/")
		if !ValidTunnelName(name) {
			writeJSON(w, http.StatusBadRequest, ActionResponse{Message: "invalid tunnel name"})
			return
		}
		n := 50
		if raw := r.URL.Query().Get("n"); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil && v > 0 {
				n = v
			}
		}
		lines, err := api.Logs(name, n)
		if err != nil {
			writeJSON(w, http.StatusNotFound, ActionResponse{Name: name, Message: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, LogsResponse{Name: name, Lines: lines})
	})
	mux.HandleFunc("/v1/tunnels/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, ActionResponse{Message: "method not allowed"})
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/v1/tunnels/")
		slash := strings.LastIndexByte(rest, '/')
		if slash <= 0 || slash == len(rest)-1 {
			writeJSON(w, http.StatusBadRequest, ActionResponse{Message: "want /v1/tunnels/{name}/{action}"})
			return
		}
		name, action := rest[:slash], rest[slash+1:]
		if !ValidTunnelName(name) {
			writeJSON(w, http.StatusBadRequest, ActionResponse{Message: "invalid tunnel name"})
			return
		}
		now := r.URL.Query().Get("now") == "1" || r.URL.Query().Get("now") == "true"
		var err error
		switch action {
		case "start":
			err = api.Start(name)
		case "stop":
			err = api.Stop(name)
		case "restart":
			err = api.Restart(name)
		case "enable":
			err = api.Enable(name, now)
		case "disable":
			err = api.Disable(name, now)
		default:
			writeJSON(w, http.StatusNotFound, ActionResponse{Name: name, Message: "unknown action: " + action})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, ActionResponse{Name: name, Message: err.Error()})
			return
		}
		st := ""
		if cur, ok := api.Tunnels()[name]; ok {
			st = cur.State
		}
		writeJSON(w, http.StatusOK, ActionResponse{OK: true, Name: name, State: st})
	})
	return mux
}
