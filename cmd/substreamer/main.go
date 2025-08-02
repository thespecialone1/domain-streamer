package main

import (
    "net/http"
    "os/exec"

    "github.com/gin-gonic/gin"
    "github.com/thespecialone1/domain-streamer/internal/job"
    "github.com/thespecialone1/domain-streamer/internal/stream"
    "github.com/thespecialone1/domain-streamer/internal/cache"
)

func main() {
    // Initialize cache
    cache, err := cache.New("./scans.db")
    if err != nil {
        panic(err)
    }

    r := gin.Default()
    
    // Enable basic CORS headers manually
    r.Use(func(c *gin.Context) {
        c.Header("Access-Control-Allow-Origin", "*")
        c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization")
        
        if c.Request.Method == "OPTIONS" {
            c.AbortWithStatus(204)
            return
        }
        
        c.Next()
    })

    r.StaticFile("/", "./web/index.html")
    r.Static("/static", "./web/static")

    r.POST("/api/scan", func(c *gin.Context) {
        var req job.ScanRequest
        if err := c.BindJSON(&req); err != nil {
            c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request format"})
            return
        }
        
        // Validate domains
        if len(req.Domains) == 0 {
            c.JSON(http.StatusBadRequest, gin.H{"error": "At least one domain is required"})
            return
        }
        
        // Set defaults
        if len(req.Tools) == 0 {
            req.Tools = []string{"subfinder", "httpx", "dnsx"}
        }
        if req.MaxWorkers <= 0 {
            req.MaxWorkers = 3
        }
        if req.HTTPWorkers <= 0 {
            req.HTTPWorkers = 10
        }

        // Always check cache but continue scanning
        cachedResults, found, _ := cache.Load(req.Domains)
        
        jobID := job.New(req, cache)
        
        response := gin.H{
            "jobID": jobID, 
            "cached": found,
        }
        
        if found && len(cachedResults) > 0 {
            response["cachedResults"] = cachedResults
        }
        
        c.JSON(200, response)
    })

    r.GET("/api/scan/:id/events", func(c *gin.Context) {
        jobID := c.Param("id")
        if jobID == "cached" {
            c.Status(http.StatusBadRequest)
            return
        }
        
        j := job.Get(jobID)
        if j == nil {
            c.JSON(http.StatusNotFound, gin.H{"error": "Job not found"})
            return
        }
        stream.ServeEvents(c.Writer, j.Events, j.Done)
    })

    r.GET("/api/scan/:id/status", func(c *gin.Context) {
        j := job.Get(c.Param("id"))
        if j == nil {
            c.JSON(http.StatusNotFound, gin.H{"error": "Job not found"})
            return
        }
        c.JSON(200, gin.H{
            "completed": j.GetProgress().Completed,
            "total": j.GetProgress().Total,
            "eta": j.GetProgress().ETASeconds,
        })
    })

    r.GET("/api/debug/tools", func(c *gin.Context) {
        tools := []string{"subfinder", "httpx", "dnsx"}
        status := make(map[string]bool)
        
        for _, tool := range tools {
            if _, err := exec.LookPath(tool); err == nil {
                status[tool] = true
            } else {
                status[tool] = false
            }
        }
        
        c.JSON(200, gin.H{"tools": status})
    })

    r.Run(":8080")
}