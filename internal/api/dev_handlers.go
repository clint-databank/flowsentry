package api

import (
	"context"
	"fmt"
	"net/http"
	"os/exec"
	"time"
)

type scenarioRequest struct {
	Scenario string `json:"scenario"`
	Rows     int    `json:"rows"`
}

func (s *Server) runScenario(w http.ResponseWriter, r *http.Request) {
	var req scenarioRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Scenario == "" {
		req.Scenario = "baseline"
	}
	if req.Rows <= 0 {
		req.Rows = 1000
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "go", "run", "-buildvcs=false", "./scripts/flowgen", "--scenario", req.Scenario, "--rows", fmt.Sprint(req.Rows)).CombinedOutput()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error(), "output": string(output)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"output": string(output)})
}
