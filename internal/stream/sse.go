package stream

import (
    "encoding/json"
    "fmt"
    "net/http"
    "time"

    "github.com/thespecialone1/domain-streamer/internal/job"
)

func ServeEvents(w http.ResponseWriter, events <-chan job.Event, done <-chan struct{}) {
    // Set SSE headers
    w.Header().Set("Content-Type", "text/event-stream")
    w.Header().Set("Cache-Control", "no-cache")
    w.Header().Set("Connection", "keep-alive")
    w.Header().Set("Access-Control-Allow-Origin", "*")
    w.Header().Set("Access-Control-Allow-Headers", "Cache-Control")

    flusher, ok := w.(http.Flusher)
    if !ok {
        http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
        return
    }

    // Send initial connection event
    fmt.Fprintf(w, "data: %s\n\n", `{"type":"connected","timestamp":`+fmt.Sprintf("%d", time.Now().Unix())+`}`)
    flusher.Flush()

    // Send keep-alive pings every 15 seconds
    ticker := time.NewTicker(15 * time.Second)
    defer ticker.Stop()

    for {
        select {
        case ev, ok := <-events:
            if !ok {
                // Channel closed, send final event
                fmt.Fprintf(w, "data: %s\n\n", `{"type":"stream_closed","timestamp":`+fmt.Sprintf("%d", time.Now().Unix())+`}`)
                flusher.Flush()
                return
            }
            
            // Add timestamp if not present
            if ev.Timestamp == 0 {
                ev.Timestamp = time.Now().Unix()
            }
            
            b, err := json.Marshal(ev)
            if err != nil {
                // Send error event if marshaling fails
                errorEvent := map[string]interface{}{
                    "type":      "error",
                    "message":   "Failed to serialize event",
                    "timestamp": time.Now().Unix(),
                }
                errorBytes, _ := json.Marshal(errorEvent)
                fmt.Fprintf(w, "data: %s\n\n", errorBytes)
            } else {
                fmt.Fprintf(w, "data: %s\n\n", b)
            }
            flusher.Flush()

        case <-done:
            // Job completed
            completeEvent := map[string]interface{}{
                "type":      "complete",
                "message":   "All events processed",
                "timestamp": time.Now().Unix(),
            }
            completeBytes, _ := json.Marshal(completeEvent)
            fmt.Fprintf(w, "data: %s\n\n", completeBytes)
            flusher.Flush()
            return

        case <-ticker.C:
            // Send keep-alive ping
            pingEvent := map[string]interface{}{
                "type":      "ping",
                "timestamp": time.Now().Unix(),
            }
            pingBytes, _ := json.Marshal(pingEvent)
            fmt.Fprintf(w, "data: %s\n\n", pingBytes)
            flusher.Flush()

        case <-w.(http.CloseNotifier).CloseNotify():
            // Client disconnected
            return
        }
    }
}