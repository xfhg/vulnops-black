package sandbox

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Hold the absent-proxy DELETE responses until every cold Exec has looked
// up the task and found no proxy. Docker accepts only one CREATE per name.
type fakeEngine struct {
	cold    int32
	ready   chan struct{}
	deletes atomic.Int32
	execs   atomic.Int32
	names   sync.Map
}

func (f *fakeEngine) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	switch op := req.Method + " " + req.URL.Path; op {
	case "GET /networks/artex-task-1":
		fmt.Fprint(w, `{"Internal":true,"Labels":{"artex.managed_by":"artex-runner","artex.task":"1"}}`)
	case "GET /networks/egress-net":
		fmt.Fprint(w, `{"Internal":false}`)
	case "DELETE /containers/artex-egress-1":
		if f.deletes.Add(1) == f.cold {
			close(f.ready)
		}
		select {
		case <-f.ready:
			w.WriteHeader(404)
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	case "DELETE /containers/artex-worker-1":
		w.WriteHeader(404)
	case "POST /containers/create":
		name := req.URL.Query().Get("name")
		if _, exists := f.names.LoadOrStore(name, true); exists {
			w.WriteHeader(409)
			fmt.Fprint(w, "container name already in use")
		} else {
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"Id":%q}`, name)
		}
	case "POST /networks/egress-net/connect", "POST /containers/artex-egress-1/start",
		"POST /containers/artex-worker-1/start":
		w.WriteHeader(204)
	case "POST /containers/artex-worker-1/exec":
		fmt.Fprintf(w, `{"Id":"exec-%d"}`, f.execs.Add(1))
	default:
		if strings.HasPrefix(op, "POST /exec/exec-") && strings.HasSuffix(op, "/start") {
			w.WriteHeader(200)
		} else if strings.HasPrefix(op, "GET /exec/exec-") && strings.HasSuffix(op, "/json") {
			fmt.Fprint(w, `{"ExitCode":0}`)
		} else {
			return nil, fmt.Errorf("unexpected fake Docker operation %s", op)
		}
	}
	return w.Result(), nil
}

func TestPinnedRunnerColdStart(t *testing.T) {
	for _, cold := range []int{1, 2, 3} {
		t.Run(fmt.Sprintf("%d-callers", cold), func(t *testing.T) {
			root := t.TempDir()
			b := NewDockerBackend(DockerConfig{
				SocketPath:    filepath.Join(root, "unused.sock"),
				WorkspaceRoot: filepath.Join(root, "tasks"), HostWorkspaceRoot: filepath.Join(root, "host-tasks"),
				AuditRoot: filepath.Join(root, "audit"), HostAuditRoot: filepath.Join(root, "host-audit"),
			})
			f := &fakeEngine{cold: int32(cold), ready: make(chan struct{})}
			b.http = &http.Client{Transport: f}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for phase, calls := range []int{cold, 3} {
				results := make(chan error, calls)
				for range calls {
					go func() {
						res, err := b.Exec(ctx, "1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
						if err == nil && res.ExitCode != 0 {
							err = fmt.Errorf("unexpected exit code %d", res.ExitCode)
						}
						results <- err
					}()
				}
				conflicts := 0
				for range calls {
					if err := <-results; err != nil {
						if !strings.Contains(err.Error(), "create container artex-egress-1: HTTP 409") {
							t.Error(err)
						}
						conflicts++
					}
				}
				want := 0
				if phase == 0 {
					want = cold - 1
				}
				t.Logf("%s: callers=%d proxy-create-409s=%d", []string{"cold", "warm"}[phase], calls, conflicts)
				if conflicts != want {
					t.Errorf("expected %d conflicts with the pinned implementation", want)
				}
			}
			if b.WorkerCount() != 1 || f.execs.Load() != 4 {
				t.Errorf("expected one task and four successful fake executions")
			}
		})
	}
}
