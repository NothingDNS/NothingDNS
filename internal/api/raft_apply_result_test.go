package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/cluster"
	"github.com/nothingdns/nothingdns/internal/util"
)

// A write the zone store refuses must get the same answer in a Raft cluster as
// on a standalone server. It used to be answered as a success, because only
// its replication was checked (F958).
func TestZoneWriteRefusalsMatchInRaftMode(t *testing.T) {
	type step struct {
		name, method, zone string
		body               map[string]any
		call               func(s *Server, w http.ResponseWriter, r *http.Request, zone string)
		want               int
	}
	create := func(s *Server, w http.ResponseWriter, r *http.Request, _ string) { s.handleCreateZone(w, r) }
	del := func(s *Server, w http.ResponseWriter, r *http.Request, z string) { s.handleDeleteZone(w, r, z) }
	add := func(s *Server, w http.ResponseWriter, r *http.Request, z string) { s.handleAddRecord(w, r, z) }
	delRec := func(s *Server, w http.ResponseWriter, r *http.Request, z string) { s.handleDeleteRecord(w, r, z) }
	update := func(s *Server, w http.ResponseWriter, r *http.Request, z string) { s.handleUpdateRecord(w, r, z) }
	newZone := func(name string) map[string]any {
		return map[string]any{"name": name, "admin_email": "hostmaster." + name, "nameservers": []string{"ns1." + name}}
	}
	steps := []step{
		{"control: create zone", http.MethodPost, "", newZone("new.example."), create, http.StatusCreated},
		{"create it again", http.MethodPost, "", newZone("new.example."), create, http.StatusConflict},
		{"create reserved zone", http.MethodPost, "", newZone("com."), create, http.StatusConflict},
		{"control: add record", http.MethodPost, "new.example.", map[string]any{"name": "www", "type": "A", "data": "192.0.2.1"}, add, http.StatusCreated},
		{"add to unknown zone", http.MethodPost, "missing.example.", map[string]any{"name": "www", "type": "A", "data": "192.0.2.1"}, add, http.StatusNotFound},
		{"add outside the zone", http.MethodPost, "new.example.", map[string]any{"name": "www.other.example.", "type": "A", "data": "192.0.2.1"}, add, http.StatusNotFound},
		{"delete unknown RRset", http.MethodDelete, "new.example.", map[string]any{"name": "nope", "type": "A"}, delRec, http.StatusNotFound},
		{"update unknown record", http.MethodPut, "new.example.", map[string]any{"name": "nope", "type": "A", "ttl": 60, "old_data": "192.0.2.8", "data": "192.0.2.9"}, update, http.StatusNotFound},
		{"delete unknown zone", http.MethodDelete, "missing.example.", nil, del, http.StatusNotFound},
		{"control: delete zone", http.MethodDelete, "new.example.", nil, del, http.StatusOK},
		{"delete it again", http.MethodDelete, "new.example.", nil, del, http.StatusNotFound},
	}
	for _, mode := range []string{"standalone", "raft"} {
		t.Run(mode, func(t *testing.T) {
			s, user := newServerWithAuthAndZones(t)
			s.zoneManager.SetZoneDir(t.TempDir())
			if mode == "raft" {
				c, err := cluster.New(cluster.Config{
					Enabled: true, AllowInsecureCluster: true, NodeID: "n1", BindAddr: "127.0.0.1",
					ConsensusMode: cluster.ConsensusRaft, DataDir: t.TempDir(),
					Peers:       []cluster.PeerConfig{{NodeID: "n1", Addr: "127.0.0.1:0"}},
					ZoneManager: s.zoneManager,
				}, util.NewLogger(util.ERROR, util.TextFormat, nil), nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.Start(); err != nil {
					t.Fatal(err)
				}
				defer c.Stop()
				for dl := time.Now().Add(15 * time.Second); !c.IsLeader(); time.Sleep(5 * time.Millisecond) {
					if time.Now().After(dl) {
						t.Fatal("no leader")
					}
				}
				s.cluster = c
			}
			for _, st := range steps {
				body, _ := json.Marshal(st.body)
				req := httptest.NewRequest(st.method, "/", bytes.NewReader(body))
				req = req.WithContext(WithUser(req.Context(), user))
				rec := httptest.NewRecorder()
				st.call(s, rec, req, st.zone)
				if rec.Code != st.want {
					t.Errorf("%s: EXPECTED %d ACTUAL %d %s", st.name, st.want, rec.Code, strings.TrimSpace(rec.Body.String()))
				}
			}
		})
	}
}
