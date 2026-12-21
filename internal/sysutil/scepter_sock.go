package sysutil

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"
)

// ErrNoSock reports that no running unit listens on the control socket.
var ErrNoSock = errors.New("no running unit socket")

// ScepterSockReq is one control-socket request (-scepter-call contract).
type ScepterSockReq struct {
	Cmd  string         `json:"cmd"`
	Args map[string]any `json:"args,omitempty"`
	ID   string         `json:"id,omitempty"`
}

// ScepterSockErr is the error line written when the scepter channel fails.
type ScepterSockErr struct {
	Err string `json:"transport_error"`
}

// ScepterSockPath returns the control socket path for the unit whose config is cfgPath.
// Lives next to the config so manager and engine derive the exact same path.
func ScepterSockPath(cfgPath string) string {
	name := strings.TrimSuffix(filepath.Base(cfgPath), filepath.Ext(cfgPath))
	return filepath.Join(filepath.Dir(cfgPath), "."+name+".scepter.sock")
}

// ParseScepterCallArgs parses -scepter-args JSON and extracts any top-level "id".
func ParseScepterCallArgs(s string) (map[string]any, string, error) {
	args := map[string]any{}
	if strings.TrimSpace(s) == "" {
		return args, "", nil
	}
	if err := json.Unmarshal([]byte(s), &args); err != nil {
		return nil, "", err
	}
	id := ""
	if v, ok := args["id"].(string); ok && v != "" {
		id = v
		delete(args, "id")
	}
	return args, id, nil
}

// CallScepterSock sends one command over the Unix socket at path and copies answer lines to w.
func CallScepterSock(path, cmd string, args map[string]any, id string, w io.Writer) error {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return ErrNoSock
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Minute))
	b, _ := json.Marshal(ScepterSockReq{Cmd: cmd, Args: args, ID: id})
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return err
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		var te ScepterSockErr
		if json.Unmarshal(sc.Bytes(), &te) == nil && te.Err != "" {
			return errors.New(te.Err)
		}
		fmt.Fprintf(w, "%s\n", sc.Bytes())
		n++
	}
	if n == 0 {
		return errors.New("the unit closed without an answer")
	}
	return nil
}

// ScepterCallSock matches the mgr.ScepterSockCall hook signature.
func ScepterCallSock(cfgPath, cmd, argsJSON string) ([]byte, bool, error) {
	args, id, err := ParseScepterCallArgs(argsJSON)
	if err != nil {
		return nil, true, err
	}
	var b bytes.Buffer
	err = CallScepterSock(ScepterSockPath(cfgPath), cmd, args, id, &b)
	if errors.Is(err, ErrNoSock) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, fmt.Errorf("scepter-call: %w", err)
	}
	return b.Bytes(), true, nil
}
