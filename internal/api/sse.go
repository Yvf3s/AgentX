package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// SSE tuning. These are deliberately small: a slow client is disconnected rather
// than allowed to hold unbounded buffered state.
const (
	sseHeartbeat = 15 * time.Second
	ssePoll      = 500 * time.Millisecond
	sseBatch     = 100
)

// handleStream streams a run's events as Server-Sent Events.
//
// # Recovery model
//
// The stream is a *view* over the durable run_events journal, never the authority.
// A client reconnecting with Last-Event-ID resumes from the next sequence; if the
// requested cursor is older than what the journal still holds, the server sends a
// `snapshot` event telling the client to refetch state, rather than pretending it
// can replay history it no longer has.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	runID := r.PathValue("id")
	if _, err := s.getRun(r.Context(), runID); err != nil {
		writeError(w, r, CodeNotFound, "run not found")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, r, CodeUnavailable, "streaming unsupported")
		return
	}

	// Resume cursor: Last-Event-ID header, else ?after=, else 0 (from the start).
	after := int64(0)
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			after = n
		}
	} else if v := r.URL.Query().Get("after"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			after = n
		}
	}

	// If the client's cursor is below the oldest retained event by more than one,
	// the events it needs have been pruned and it must take a snapshot instead of
	// being handed a gap. (With no retention pruning this never fires; the check is
	// correct for when a retention floor exists.)
	var oldest int64
	if err := s.deps.Store.Pool().QueryRow(r.Context(),
		`select coalesce(min(seq), 0) from run_events where run_id = $1`, runID).Scan(&oldest); err == nil {
		if oldest > 0 && after > 0 && after < oldest-1 {
			writeSSEHeaders(w)
			writeSSEEvent(w, "snapshot", "", map[string]string{"reason": "cursor expired"})
			flusher.Flush()
		}
	}

	ctx := r.Context()
	writeSSEHeaders(w)
	// Tell the client the stream is live so it can stop showing "connecting".
	// The open marker carries no id: an id here would be mistaken for a data
	// sequence by a client tracking Last-Event-ID.
	writeSSEEvent(w, "open", "", map[string]string{"run_id": runID})
	flusher.Flush()

	heartbeat := time.NewTicker(sseHeartbeat)
	defer heartbeat.Stop()
	poll := time.NewTicker(ssePoll)
	defer poll.Stop()

	cursor := after
	for {
		select {
		case <-ctx.Done():
			// Client disconnected: release everything. No goroutine is left behind.
			return
		case <-heartbeat.C:
			if !writeSSEComment(w, "hb") {
				return
			}
			flusher.Flush()
		case <-poll.C:
			events, err := s.fetchEventsAfter(ctx, runID, cursor, sseBatch)
			if err != nil {
				return
			}
			for _, ev := range events {
				if !writeSSEEvent(w, ev.Kind, strconv.Itoa(ev.Seq), ev) {
					return
				}
				cursor = int64(ev.Seq)
			}
			if len(events) > 0 {
				flusher.Flush()
			}
			// If the run is terminal and we have caught up, close the stream.
			if s.runTerminal(ctx, runID) && len(events) == 0 {
				writeSSEEvent(w, "close", "", map[string]string{"reason": "terminal"})
				flusher.Flush()
				return
			}
		}
	}
}

// fetchEventsAfter returns up to limit events with seq > after, in order.
func (s *Server) fetchEventsAfter(ctx context.Context, runID string, after int64, limit int) ([]EventDTO, error) {
	rows, err := s.deps.Store.Pool().Query(ctx, `
		select id, run_id, seq, kind, payload, coalesce(event_id,''), created_at
		  from run_events where run_id = $1 and seq > $2 order by seq limit $3`,
		runID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EventDTO, 0, limit)
	for rows.Next() {
		var d EventDTO
		if err := rows.Scan(&d.ID, &d.RunID, &d.Seq, &d.Kind, &d.Payload, &d.EventID, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// runTerminal reports whether a run has reached a terminal status.
func (s *Server) runTerminal(ctx context.Context, runID string) bool {
	var status string
	if err := s.deps.Store.Pool().QueryRow(ctx,
		`select status from runs where id = $1`, runID).Scan(&status); err != nil {
		return false
	}
	switch status {
	case "COMPLETED", "PARTIAL", "FAILED", "CANCELLED":
		return true
	}
	return false
}

// writeSSEHeaders sets the SSE response headers.
func writeSSEHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
}

// writeSSEEvent writes one event. It returns false if the write failed (the client
// is gone), so the caller stops.
func writeSSEEvent(w http.ResponseWriter, event, id string, data any) bool {
	body, err := json.Marshal(data)
	if err != nil {
		return false
	}
	if id != "" {
		if _, err := fmt.Fprintf(w, "id: %s\n", id); err != nil {
			return false
		}
	}
	if event != "" {
		if _, err := fmt.Fprintf(w, "event: %s\n", event); err != nil {
			return false
		}
	}
	// A data payload must not contain raw newlines; JSON encoding guarantees that.
	if _, err := fmt.Fprintf(w, "data: %s\n\n", body); err != nil {
		return false
	}
	return true
}

// writeSSEComment writes a comment line (used for heartbeats).
func writeSSEComment(w http.ResponseWriter, text string) bool {
	_, err := fmt.Fprintf(w, ": %s\n\n", text)
	return err == nil
}
