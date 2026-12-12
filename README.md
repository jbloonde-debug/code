========== D:\NovaHost\engine.go ==========
package main

import (
        "context"
        "crypto/tls"
        "encoding/json"
        "fmt"
        "mime"
        "net"
        "net/http"
        "os"
        "path"
        "path/filepath"
        "strings"
        "sync"
        "time"
)

func writeNovaHost404(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "text/html; charset=utf-8")
        w.WriteHeader(http.StatusNotFound)

        _, _ = fmt.Fprint(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>404 Not Found - NovaHost</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#f4f6f9;color:#303846;font-family:Arial,Helvetica,sans-serif}
main{max-width:760px;margin:12vh auto;padding:48px 40px;background:#fff;border:1px solid #e1e5eb}
h1{font-size:30px;font-weight:500;margin:0 0 24px}
p{font-size:15px;line-height:1.7;color:#586273}
.code{font-size:64px;font-weight:700;color:#e11d48;margin-bottom:12px}
footer{margin-top:38px;padding-top:18px;border-top:1px solid #e5e7eb;font-size:13px;color:#7b8492}
@media(max-width:600px){main{margin:6vh 16px;padding:30px 22px}.code{font-size:48px}}
</style>
</head>
<body>
<main>
<div class="code">404</div>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<footer>NovaHost Engine Web Server</footer>
</main>
</body>
</html>`)
}

type EngineStatus struct {
        Running bool   `json:"running"`
        Address string `json:"address"`
        Port    int    `json:"port"`
        URL     string `json:"url"`
        Root    string `json:"root"`
        PID     int    `json:"pid"`
        Uptime  int64  `json:"uptime"`
        Error   string `json:"error"`
}

type EngineService struct {
        opMu          sync.Mutex
        mu            sync.Mutex
        server        *http.Server
        listener      net.Listener
        httpsServer   *http.Server
        httpsListener net.Listener
        php           *PHPProcessManager
        running       bool
        startedAt     time.Time
        lastError     string
        config        EngineConfig
        virtualHosts  *VirtualHostsStore
        redis         *RedisService
}

func (e *EngineService) Start() EngineStatus {
        e.opMu.Lock()
        defer e.opMu.Unlock()

        e.mu.Lock()
        defer e.mu.Unlock()

        if e.running {
                return e.statusLocked()
        }

        cfg, root, err := loadEngineConfig()
        if err != nil {
                e.lastError = err.Error()
                return e.statusLocked()
        }

        virtualHostsConfig, err := loadVirtualHostsConfig()
        if err != nil {
                e.lastError = fmt.Sprintf("Virtual Hosts configuration failed: %v", err)
                return e.statusLocked()
        }

        virtualHostsStore := &VirtualHostsStore{}
        virtualHostsStore.Set(virtualHostsConfig)
        sslCfg, err := loadSSLConfig(root, cfg.Server.Port)
        if err != nil {
                e.lastError = fmt.Sprintf("SSL configuration failed: %v", err)
                return e.statusLocked()
        }

        address := net.JoinHostPort(
                cfg.Server.Address,
                fmt.Sprint(cfg.Server.Port),
        )

        httpListener, err := net.Listen("tcp", address)
        if err != nil {
                e.lastError = fmt.Sprintf("Cannot listen on %s: %v", address, err)
                return e.statusLocked()
        }

        var httpsListener net.Listener

        if sslCfg.Enabled {
                httpsAddress := net.JoinHostPort(
                        sslCfg.ListenAddress,
                        fmt.Sprint(sslCfg.ListenPort),
                )

                httpsListener, err = net.Listen("tcp", httpsAddress)
                if err != nil {
                        _ = httpListener.Close()
                        e.lastError = fmt.Sprintf("Cannot listen on HTTPS address %s: %v", httpsAddress, err)
                        return e.statusLocked()
                }
        }

        closeListeners := func() {
                _ = httpListener.Close()
                if httpsListener != nil {
                        _ = httpsListener.Close()
                }
        }

        var phpManager *PHPProcessManager

        if cfg.PHP.Enabled {
                host, _, splitErr := net.SplitHostPort(cfg.PHP.ListenAddress)
                if splitErr != nil {
                        closeListeners()
                        e.lastError = fmt.Sprintf("Invalid PHP FastCGI address: %v", splitErr)
                        return e.statusLocked()
                }

                ip := net.ParseIP(host)
                if ip == nil || !ip.IsLoopback() {
                        closeListeners()
                        e.lastError = "PHP FastCGI must listen on a loopback IP address"
                        return e.statusLocked()
                }

                phpManager = &PHPProcessManager{}

                logPath := ""
                if cfg.Logging.ErrorLog != "" {
                        logPath = filepath.Join(
                                filepath.Dir(cfg.Logging.ErrorLog),
                                "php-error.log",
                        )
                }

                if err := phpManager.Start(
                        cfg.PHP.CGIPath,
                        cfg.PHP.ListenAddress,
                        logPath,
                ); err != nil {
                        _ = phpManager.Stop()
                        closeListeners()
                        e.lastError = fmt.Sprintf("PHP startup failed: %v", err)
                        return e.statusLocked()
                }
        }
        handler := newRequestLoggingHandler(newEngineHandler(cfg, phpManager, virtualHostsStore, e.redis), cfg.Logging.AccessLog, cfg.Logging.ErrorLog)

        server := &http.Server{
                Handler:           handler,
                ReadHeaderTimeout: engineReadHeaderTimeout(cfg),
        }

        var httpsServer *http.Server

        if sslCfg.Enabled {
                httpsServer = &http.Server{
                        Handler:           handler,
                        ReadHeaderTimeout: engineReadHeaderTimeout(cfg),
                }
        }

        e.config = cfg
        e.virtualHosts = virtualHostsStore
        e.php = phpManager
        e.server = server
        e.listener = httpListener
        e.httpsServer = httpsServer
        e.httpsListener = httpsListener
        e.running = true
        e.startedAt = time.Now()
        e.lastError = ""

        go func() {
                serveErr := server.Serve(httpListener)
                if serveErr != nil && serveErr != http.ErrServerClosed {
                        e.handleServeError(server, "HTTP", serveErr)
                }
        }()

        if httpsServer != nil {
                tlsListener := tls.NewListener(httpsListener, sslCfg.tlsConfig())

                go func() {
                        serveErr := httpsServer.Serve(tlsListener)
                        if serveErr != nil && serveErr != http.ErrServerClosed {
                                e.handleServeError(httpsServer, "HTTPS", serveErr)
                        }
                }()
        }
        return e.statusLocked()
}

func (e *EngineService) Stop() EngineStatus {
        e.opMu.Lock()
        defer e.opMu.Unlock()

        return e.stopServers("", nil)
}

func (e *EngineService) handleServeError(
        server *http.Server,
        protocol string,
        serveErr error,
) {
        e.opMu.Lock()
        defer e.opMu.Unlock()

        e.mu.Lock()
        active := e.server == server || e.httpsServer == server
        e.mu.Unlock()

        if !active {
                return
        }

        e.stopServers(protocol, serveErr)
}

func (e *EngineService) stopServers(
        protocol string,
        serveErr error,
) EngineStatus {
        e.mu.Lock()

        httpServer := e.server
        httpsServer := e.httpsServer
        httpListener := e.listener
        httpsListener := e.httpsListener
        php := e.php

        hadRuntime := httpServer != nil ||
                httpsServer != nil ||
                httpListener != nil ||
                httpsListener != nil ||
                php != nil
        e.server = nil
        e.listener = nil
        e.httpsServer = nil
        e.httpsListener = nil
        e.php = nil
        e.running = false

        e.mu.Unlock()

        ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)

        var shutdownErrors []string

        servers := []*http.Server{httpServer, httpsServer}

        for _, server := range servers {
                if server == nil {
                        continue
                }

                if err := server.Shutdown(ctx); err != nil {
                        _ = server.Close()
                        shutdownErrors = append(shutdownErrors, err.Error())
                }
        }

        cancel()

        if httpServer == nil && httpListener != nil {
                _ = httpListener.Close()
        }

        if httpsServer == nil && httpsListener != nil {
                _ = httpsListener.Close()
        }

        var phpErr error
        if php != nil {
                phpErr = php.Stop()
        }

        var messages []string

        if serveErr != nil {
                messages = append(
                        messages,
                        fmt.Sprintf("%s server stopped unexpectedly: %v", protocol, serveErr),
                )
        }

        messages = append(messages, shutdownErrors...)

        if phpErr != nil {
                messages = append(
                        messages,
                        fmt.Sprintf("PHP shutdown failed: %v", phpErr),
                )
        }

        e.mu.Lock()

        if len(messages) > 0 {
                e.lastError = strings.Join(messages, "; ")
        } else if hadRuntime {
                e.lastError = ""
        }

        status := e.statusLocked()

        e.mu.Unlock()

        return status
}
func (e *EngineService) Status() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        return e.statusLocked()
}

func (e *EngineService) statusLocked() EngineStatus {
        address := "127.0.0.1"
        port := 8080
        root := ""

        if e.config.Server.Address != "" {
                address = e.config.Server.Address
        }

        if e.config.Server.Port > 0 {
                port = e.config.Server.Port
        }

        if e.config.Web.DocumentRoot != "" {
                root = e.config.Web.DocumentRoot
        }

        var uptime int64
        if e.running && !e.startedAt.IsZero() {
                uptime = int64(time.Since(e.startedAt).Seconds())
        }

        return EngineStatus{
                Running: e.running,
                Address: address,
                Port:    port,
                URL:     fmt.Sprintf("http://%s:%d", address, port),
                Root:    root,
                PID:     os.Getpid(),
                Uptime:  uptime,
                Error:   e.lastError,
        }
}

var engineLogMu sync.Mutex

type engineLogResponseWriter struct {
        http.ResponseWriter
        status int
        size   int
}

func (w *engineLogResponseWriter) WriteHeader(status int) {
        if w.status != 0 {
                return
        }
        w.status = status
        w.ResponseWriter.WriteHeader(status)
}

func (w *engineLogResponseWriter) Write(data []byte) (int, error) {
        if w.status == 0 {
                w.WriteHeader(http.StatusOK)
        }
        n, err := w.ResponseWriter.Write(data)
        w.size += n
        return n, err
}

func (w *engineLogResponseWriter) Unwrap() http.ResponseWriter {
        return w.ResponseWriter
}

func appendEngineLog(filePath, entry string) {
        if filePath == "" {
                return
        }

        engineLogMu.Lock()
        defer engineLogMu.Unlock()

        if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
                return
        }

        file, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
        if err != nil {
                return
        }
        defer file.Close()

        _, _ = fmt.Fprintln(file, entry)
}

func newRequestLoggingHandler(handler http.Handler, accessLog, errorLog string) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                started := time.Now()
                tracked := &engineLogResponseWriter{ResponseWriter: w}

                handler.ServeHTTP(tracked, r)

                status := tracked.status
                if status == 0 {
                        status = http.StatusOK
                }

                remoteIP := r.RemoteAddr
                if host, _, err := net.SplitHostPort(remoteIP); err == nil {
                        remoteIP = host
                }

                timestamp := started.Format("02/Jan/2006:15:04:05 -0700")
                duration := time.Since(started)

                entry := fmt.Sprintf(
                        "%s - - [%s] %q %d %d %s",
                        remoteIP,
                        timestamp,
                        r.Method+" "+r.URL.RequestURI()+" "+r.Proto,
                        status,
                        tracked.size,
                        duration,
                )

                appendEngineLog(accessLog, entry)

                if status >= 400 {
                        appendEngineLog(errorLog, fmt.Sprintf(
                                "[%s] %s host=%s method=%s path=%s status=%d",
                                time.Now().Format(time.RFC3339),
                                remoteIP,
                                r.Host,
                                r.Method,
                                r.URL.RequestURI(),
                                status,
                        ))
                }
        })
}
func normalizeRequestHost(host string) string {
        host = strings.TrimSpace(host)

        if parsedHost, _, err := net.SplitHostPort(host); err == nil {
                host = parsedHost
        } else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
                host = strings.Trim(host, "[]")
        }

        return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func loadPhpMyAdminPublicRoot() (string, error) {
        root, err := findNovaHostRoot()
        if err != nil {
                return "", fmt.Errorf("failed to locate NovaHost root: %w", err)
        }

        configPath := filepath.Join(root, "conf", "runtime-paths.txt")
        data, err := os.ReadFile(configPath)
        if err != nil {
                return "", fmt.Errorf("failed to read runtime-paths.txt: %w", err)
        }

        var installRoot string
        for _, line := range strings.Split(string(data), "\n") {
                line = strings.TrimSpace(line)
                if line == "" || strings.HasPrefix(line, "#") {
                        continue
                }

                key, value, ok := strings.Cut(line, "=")
                if ok && strings.EqualFold(strings.TrimSpace(key), "PHPMYADMIN_HOME") {
                        installRoot = strings.Trim(strings.TrimSpace(value), "\"")
                        break
                }
        }

        if installRoot == "" {
                return "", fmt.Errorf("PHPMYADMIN_HOME is missing from runtime-paths.txt")
        }

        publicRoot, err := filepath.Abs(filepath.Join(installRoot, "public"))
        if err != nil {
                return "", err
        }

        publicRoot, err = filepath.EvalSymlinks(publicRoot)
        if err != nil {
                return "", fmt.Errorf("phpMyAdmin public directory is unavailable: %w", err)
        }

        info, err := os.Stat(publicRoot)
        if err != nil || !info.IsDir() {
                return "", fmt.Errorf("phpMyAdmin public path is not a directory")
        }

        indexPath, err := filepath.EvalSymlinks(filepath.Join(publicRoot, "index.php"))
        if err != nil || !isInsideRoot(publicRoot, indexPath) {
                return "", fmt.Errorf("phpMyAdmin public index.php is unavailable")
        }

        return publicRoot, nil
}
func newEngineHandler(cfg EngineConfig, php *PHPProcessManager, virtualHosts *VirtualHostsStore, redisService *RedisService) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                if r.Method != http.MethodGet &&
                        r.Method != http.MethodHead &&
                        r.Method != http.MethodPost {

                        w.Header().Set("Allow", "GET, HEAD, POST")
                        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
                        return
                }

                if r.URL.Path == "/api/redis" || strings.HasPrefix(r.URL.Path, "/api/redis/") {
                        host := normalizeRequestHost(r.Host)
                        remoteHost, _, splitErr := net.SplitHostPort(r.RemoteAddr)
                        remoteIP := net.ParseIP(remoteHost)

                        if splitErr != nil || remoteIP == nil || !remoteIP.IsLoopback() ||
                                (host != "localhost" && host != "127.0.0.1" && host != "::1") {
                                http.Error(w, "Redis Admin API is restricted to local access", http.StatusForbidden)
                                return
                        }
                        if r.URL.Path == "/api/redis/command" {
                                if r.Method != http.MethodPost {
                                        w.Header().Set("Allow", "POST")
                                        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
                                        return
                                }
                        } else if r.Method != http.MethodGet && r.Method != http.MethodHead {
                                w.Header().Set("Allow", "GET, HEAD")
                                http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
                                return
                        }

                        if redisService == nil {
                                http.Error(w, "Redis service unavailable", http.StatusServiceUnavailable)
                                return
                        }

                        w.Header().Set("Content-Type", "application/json; charset=utf-8")
                        w.Header().Set("Cache-Control", "no-store")

                        switch r.URL.Path {
                        case "/api/redis/status":
                                status := redisService.Status()
                                keyCount, usedMemory, uptime, running := redisService.AdminStats()

                                _ = json.NewEncoder(w).Encode(map[string]interface{}{
                                        "running":    status.Running && running,
                                        "address":    status.Address,
                                        "port":       status.Port,
                                        "keyCount":   keyCount,
                                        "usedMemory": usedMemory,
                                        "uptime":     uptime,
                                        "error":      status.Error,
                                })
                                return

                        case "/api/redis/keys":
                                keys, running := redisService.AdminKeys()
                                if !running {
                                        http.Error(w, "Redis is not running", http.StatusServiceUnavailable)
                                        return
                                }

                                _ = json.NewEncoder(w).Encode(map[string]interface{}{
                                        "keys": keys,
                                })
                                return

                        case "/api/redis/clients":
                                clients, running := redisService.AdminClients()
                                if !running {
                                        http.Error(w, "Redis is not running", http.StatusServiceUnavailable)
                                        return
                                }

                                _ = json.NewEncoder(w).Encode(map[string]interface{}{
                                        "clients": clients,
                                        "count":   len(clients),
                                })
                                return
                        case "/api/redis/key":
                                key := r.URL.Query().Get("name")
                                if key == "" {
                                        http.Error(w, "Missing key name", http.StatusBadRequest)
                                        return
                                }

                                keyType, exists, running := redisService.AdminType(key)
                                if !running {
                                        http.Error(w, "Redis is not running", http.StatusServiceUnavailable)
                                        return
                                }
                                if !exists {
                                        http.Error(w, "Key not found", http.StatusNotFound)
                                        return
                                }

                                ttl, _ := redisService.AdminTTL(key)
                                response := map[string]interface{}{
                                        "key":  key,
                                        "type": keyType,
                                        "ttl":  ttl,
                                }

                                switch keyType {
                                case "string":
                                        value, found, _ := redisService.AdminGet(key)
                                        if !found {
                                                http.Error(w, "Key not found", http.StatusNotFound)
                                                return
                                        }
                                        response["value"] = value

                                case "hash":
                                        fields, active, err := redisService.AdminHGetAll(key)
                                        if !active {
                                                http.Error(w, "Redis is not running", http.StatusServiceUnavailable)
                                                return
                                        }
                                        if err != nil {
                                                http.Error(w, err.Error(), http.StatusInternalServerError)
                                                return
                                        }
                                        response["fields"] = fields
                                }

                                _ = json.NewEncoder(w).Encode(response)
                                return
                        case "/api/redis/command":
                                var request struct {
                                        Args []string `json:"args"`
                                }

                                r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
                                decoder := json.NewDecoder(r.Body)
                                if err := decoder.Decode(&request); err != nil {
                                        http.Error(w, "Invalid command request: "+err.Error(), http.StatusBadRequest)
                                        return
                                }

                                if len(request.Args) == 0 {
                                        http.Error(w, "Command arguments are required", http.StatusBadRequest)
                                        return
                                }

                                result, running, err := redisService.AdminExecute(request.Args)
                                if !running {
                                        http.Error(w, "Redis is not running", http.StatusServiceUnavailable)
                                        return
                                }
                                if err != nil {
                                        w.WriteHeader(http.StatusBadRequest)
                                        _ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
                                        return
                                }

                                _ = json.NewEncoder(w).Encode(map[string]string{"result": result})
                                return

                        default:
                                writeNovaHost404(w, r)
                                return
                        }
                }
                isPhpMyAdmin := r.URL.Path == "/phpmyadmin" || strings.HasPrefix(r.URL.Path, "/phpmyadmin/")
                if isPhpMyAdmin {
                        host := normalizeRequestHost(r.Host)
                        if host != "localhost" && host != "127.0.0.1" {
                                http.Error(w, "phpMyAdmin is restricted to local access", http.StatusForbidden)
                                return
                        }
                }
                if r.URL.Path == "/phpmyadmin" {
                        target := *r.URL
                        target.Path = "/phpmyadmin/"
                        http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
                        return
                }

                rootPath := cfg.Web.DocumentRoot
                defaultDocuments := cfg.Web.DefaultDocuments
                phpEnabled := cfg.PHP.Enabled

                requestHost := normalizeRequestHost(r.Host)
                isVirtualHost := false
                var err error

                if isPhpMyAdmin {
                        rootPath, err = loadPhpMyAdminPublicRoot()
                        if err != nil {
                                http.Error(w, "phpMyAdmin is unavailable: "+err.Error(), http.StatusServiceUnavailable)
                                return
                        }
                        defaultDocuments = []string{"index.php"}
                } else if virtualHosts != nil {
                        if host, found := virtualHosts.Find(requestHost); found && host.Enabled {
                                isVirtualHost = true
                                rootPath = host.DocumentRoot
                                defaultDocuments = host.DefaultDocuments
                                phpEnabled = phpEnabled && host.PHPEnabled
                        }
                }

                root, err := filepath.EvalSymlinks(rootPath)
                if err != nil {
                        http.Error(w, "Web root unavailable", http.StatusInternalServerError)
                        return
                }

                if r.URL.Path == "/" && !isVirtualHost && (requestHost == "localhost" || requestHost == "127.0.0.1") {
                        r.URL.Path = "/dashboard/"
                }
                cleanURL := path.Clean("/" + r.URL.Path)
                relativeURL := strings.TrimPrefix(cleanURL, "/")
                if isPhpMyAdmin {
                        relativeURL = strings.TrimPrefix(cleanURL, "/phpmyadmin")
                        relativeURL = strings.TrimPrefix(relativeURL, "/")
                }
                candidate := filepath.Join(root, filepath.FromSlash(relativeURL))

                candidate, err = filepath.Abs(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        writeNovaHost404(w, r)
                        return
                }

                candidate, err = filepath.EvalSymlinks(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        writeNovaHost404(w, r)
                        return
                }

                info, err := os.Stat(candidate)
                if err != nil {
                        writeNovaHost404(w, r)
                        return
                }

                if info.IsDir() {
                        if !strings.HasSuffix(r.URL.Path, "/") {
                                http.Redirect(w, r, r.URL.Path+"/", http.StatusPermanentRedirect)
                                return
                        }

                        found := false

                        for _, name := range defaultDocuments {
                                if name == "" || filepath.Base(name) != name {
                                        continue
                                }

                                indexPath := filepath.Join(candidate, name)
                                resolvedIndex, resolveErr := filepath.EvalSymlinks(indexPath)

                                if resolveErr != nil || !isInsideRoot(root, resolvedIndex) {
                                        continue
                                }

                                indexInfo, statErr := os.Stat(resolvedIndex)
                                if statErr != nil || indexInfo.IsDir() {
                                        continue
                                }

                                candidate = resolvedIndex
                                info = indexInfo
                                found = true
                                break
                        }

                        if !found {
                                http.Error(w, "Directory listing is disabled", http.StatusForbidden)
                                return
                        }
                }

                if strings.EqualFold(filepath.Ext(candidate), ".php") {
                        if !phpEnabled || php == nil || !php.IsRunning() {
                                http.Error(w, "PHP FastCGI is unavailable", http.StatusServiceUnavailable)
                                return
                        }

                        if err := php.Execute(
                                w,
                                r,
                                candidate,
                                root,
                                "NovaHost",
                        ); err != nil {
                                http.Error(
                                        w,
                                        "PHP execution failed: "+err.Error(),
                                        http.StatusBadGateway,
                                )
                        }
                        return
                }

                if r.Method == http.MethodPost {
                        w.Header().Set("Allow", "GET, HEAD")
                        http.Error(w, "Method not allowed for static files", http.StatusMethodNotAllowed)
                        return
                }

                file, err := os.Open(candidate)
                if err != nil {
                        writeNovaHost404(w, r)
                        return
                }
                defer file.Close()

                if contentType := mime.TypeByExtension(filepath.Ext(candidate)); contentType != "" {
                        w.Header().Set("Content-Type", contentType)
                }

                http.ServeContent(w, r, filepath.Base(candidate), info.ModTime(), file)
        })
}


========== D:\NovaHost\backup\Before_HTTPS_Engine_Integration_20261130_005116\engine.go ==========
package main

import (
        "context"
        "fmt"
        "mime"
        "net"
        "net/http"
        "os"
        "path"
        "path/filepath"
        "strings"
        "sync"
        "time"
)

type EngineStatus struct {
        Running bool   `json:"running"`
        Address string `json:"address"`
        Port    int    `json:"port"`
        URL     string `json:"url"`
        Root    string `json:"root"`
        PID     int    `json:"pid"`
        Uptime  int64  `json:"uptime"`
        Error   string `json:"error"`
}

type EngineService struct {
        mu        sync.Mutex
        server    *http.Server
        listener  net.Listener
        php       *PHPProcessManager
        running   bool
        startedAt time.Time
        lastError string
        config    EngineConfig
}

func (e *EngineService) Start() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        if e.running {
                return e.statusLocked()
        }

        cfg, _, err := loadEngineConfig()
        if err != nil {
                e.lastError = err.Error()
                return e.statusLocked()
        }

        var phpManager *PHPProcessManager

        if cfg.PHP.Enabled {
                host, _, splitErr := net.SplitHostPort(cfg.PHP.ListenAddress)
                if splitErr != nil {
                        e.lastError = fmt.Sprintf("Invalid PHP FastCGI address: %v", splitErr)
                        return e.statusLocked()
                }

                ip := net.ParseIP(host)
                if ip == nil || !ip.IsLoopback() {
                        e.lastError = "PHP FastCGI must listen on a loopback IP address"
                        return e.statusLocked()
                }

                phpManager = &PHPProcessManager{}

                logPath := ""
                if cfg.Logging.ErrorLog != "" {
                        logPath = filepath.Join(
                                filepath.Dir(cfg.Logging.ErrorLog),
                                "php-error.log",
                        )
                }

                if err := phpManager.Start(
                        cfg.PHP.CGIPath,
                        cfg.PHP.ListenAddress,
                        logPath,
                ); err != nil {
                        e.lastError = fmt.Sprintf("PHP startup failed: %v", err)
                        return e.statusLocked()
                }
        }

        address := net.JoinHostPort(
                cfg.Server.Address,
                fmt.Sprint(cfg.Server.Port),
        )

        listener, err := net.Listen("tcp", address)
        if err != nil {
                if phpManager != nil {
                        _ = phpManager.Stop()
                }

                e.lastError = fmt.Sprintf("Cannot listen on %s: %v", address, err)
                return e.statusLocked()
        }

        e.config = cfg
        e.php = phpManager

        server := &http.Server{
                Handler:           newEngineHandler(cfg, phpManager),
                ReadHeaderTimeout: engineReadHeaderTimeout(cfg),
        }

        e.server = server
        e.listener = listener
        e.running = true
        e.startedAt = time.Now()
        e.lastError = ""

        go func() {
                serveErr := server.Serve(listener)

                e.mu.Lock()

                if e.server == server {
                        e.running = false
                        e.server = nil
                        e.listener = nil

                        php := e.php
                        e.php = nil

                        if serveErr != nil && serveErr != http.ErrServerClosed {
                                e.lastError = serveErr.Error()
                        }

                        e.mu.Unlock()

                        if serveErr != http.ErrServerClosed && php != nil {
                                _ = php.Stop()
                        }
                        return
                }

                e.mu.Unlock()
        }()

        return e.statusLocked()
}

func (e *EngineService) Stop() EngineStatus {
        e.mu.Lock()

        server := e.server
        php := e.php

        if server == nil {
                e.running = false
                e.php = nil
                status := e.statusLocked()
                e.mu.Unlock()

                if php != nil {
                        if err := php.Stop(); err != nil {
                                status.Error = err.Error()
                        }
                }

                return status
        }

        e.mu.Unlock()

        ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        shutdownErr := server.Shutdown(ctx)
        cancel()

        if shutdownErr != nil {
                _ = server.Close()
        }

        e.mu.Lock()

        if e.server == server {
                e.running = false
                e.server = nil
                e.listener = nil
        }

        if e.php == php {
                e.php = nil
        }

        if shutdownErr != nil {
                e.lastError = fmt.Sprintf("Shutdown failed: %v", shutdownErr)
        } else {
                e.lastError = ""
        }

        status := e.statusLocked()
        e.mu.Unlock()

        if php != nil {
                if err := php.Stop(); err != nil {
                        status.Error = fmt.Sprintf("PHP shutdown failed: %v", err)
                }
        }

        return status
}

func (e *EngineService) Status() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        return e.statusLocked()
}

func (e *EngineService) statusLocked() EngineStatus {
        address := "127.0.0.1"
        port := 8080
        root := ""

        if e.config.Server.Address != "" {
                address = e.config.Server.Address
        }

        if e.config.Server.Port > 0 {
                port = e.config.Server.Port
        }

        if e.config.Web.DocumentRoot != "" {
                root = e.config.Web.DocumentRoot
        }

        var uptime int64
        if e.running && !e.startedAt.IsZero() {
                uptime = int64(time.Since(e.startedAt).Seconds())
        }

        return EngineStatus{
                Running: e.running,
                Address: address,
                Port:    port,
                URL:     fmt.Sprintf("http://%s:%d", address, port),
                Root:    root,
                PID:     os.Getpid(),
                Uptime:  uptime,
                Error:   e.lastError,
        }
}

func newEngineHandler(cfg EngineConfig, php *PHPProcessManager) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                if r.Method != http.MethodGet &&
                        r.Method != http.MethodHead &&
                        r.Method != http.MethodPost {

                        w.Header().Set("Allow", "GET, HEAD, POST")
                        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
                        return
                }

                root, err := filepath.EvalSymlinks(cfg.Web.DocumentRoot)
                if err != nil {
                        http.Error(w, "Web root unavailable", http.StatusInternalServerError)
                        return
                }

                cleanURL := path.Clean("/" + r.URL.Path)
                relativeURL := strings.TrimPrefix(cleanURL, "/")
                candidate := filepath.Join(root, filepath.FromSlash(relativeURL))

                candidate, err = filepath.Abs(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        http.NotFound(w, r)
                        return
                }

                candidate, err = filepath.EvalSymlinks(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        http.NotFound(w, r)
                        return
                }

                info, err := os.Stat(candidate)
                if err != nil {
                        http.NotFound(w, r)
                        return
                }

                if info.IsDir() {
                        if !strings.HasSuffix(r.URL.Path, "/") {
                                http.Redirect(w, r, r.URL.Path+"/", http.StatusPermanentRedirect)
                                return
                        }

                        found := false

                        for _, name := range cfg.Web.DefaultDocuments {
                                if name == "" || filepath.Base(name) != name {
                                        continue
                                }

                                indexPath := filepath.Join(candidate, name)
                                resolvedIndex, resolveErr := filepath.EvalSymlinks(indexPath)

                                if resolveErr != nil || !isInsideRoot(root, resolvedIndex) {
                                        continue
                                }

                                indexInfo, statErr := os.Stat(resolvedIndex)
                                if statErr != nil || indexInfo.IsDir() {
                                        continue
                                }

                                candidate = resolvedIndex
                                info = indexInfo
                                found = true
                                break
                        }

                        if !found {
                                http.Error(w, "Directory listing is disabled", http.StatusForbidden)
                                return
                        }
                }

                if strings.EqualFold(filepath.Ext(candidate), ".php") {
                        if !cfg.PHP.Enabled || php == nil || !php.IsRunning() {
                                http.Error(w, "PHP FastCGI is unavailable", http.StatusServiceUnavailable)
                                return
                        }

                        if err := php.Execute(
                                w,
                                r,
                                candidate,
                                root,
                                "NovaHost Web Engine",
                        ); err != nil {
                                http.Error(
                                        w,
                                        "PHP execution failed: "+err.Error(),
                                        http.StatusBadGateway,
                                )
                        }
                        return
                }

                if r.Method == http.MethodPost {
                        w.Header().Set("Allow", "GET, HEAD")
                        http.Error(w, "Method not allowed for static files", http.StatusMethodNotAllowed)
                        return
                }

                file, err := os.Open(candidate)
                if err != nil {
                        http.NotFound(w, r)
                        return
                }
                defer file.Close()

                if contentType := mime.TypeByExtension(filepath.Ext(candidate)); contentType != "" {
                        w.Header().Set("Content-Type", contentType)
                }

                http.ServeContent(w, r, filepath.Base(candidate), info.ModTime(), file)
        })
}


========== D:\NovaHost\backup\Before_HTTPS_Integration_20261129_225136\engine.go ==========
package main

import (
        "context"
        "fmt"
        "mime"
        "net"
        "net/http"
        "os"
        "path"
        "path/filepath"
        "strings"
        "sync"
        "time"
)

type EngineStatus struct {
        Running bool   `json:"running"`
        Address string `json:"address"`
        Port    int    `json:"port"`
        URL     string `json:"url"`
        Root    string `json:"root"`
        PID     int    `json:"pid"`
        Uptime  int64  `json:"uptime"`
        Error   string `json:"error"`
}

type EngineService struct {
        mu        sync.Mutex
        server    *http.Server
        listener  net.Listener
        php       *PHPProcessManager
        running   bool
        startedAt time.Time
        lastError string
        config    EngineConfig
}

func (e *EngineService) Start() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        if e.running {
                return e.statusLocked()
        }

        cfg, _, err := loadEngineConfig()
        if err != nil {
                e.lastError = err.Error()
                return e.statusLocked()
        }

        var phpManager *PHPProcessManager

        if cfg.PHP.Enabled {
                host, _, splitErr := net.SplitHostPort(cfg.PHP.ListenAddress)
                if splitErr != nil {
                        e.lastError = fmt.Sprintf("Invalid PHP FastCGI address: %v", splitErr)
                        return e.statusLocked()
                }

                ip := net.ParseIP(host)
                if ip == nil || !ip.IsLoopback() {
                        e.lastError = "PHP FastCGI must listen on a loopback IP address"
                        return e.statusLocked()
                }

                phpManager = &PHPProcessManager{}

                logPath := ""
                if cfg.Logging.ErrorLog != "" {
                        logPath = filepath.Join(
                                filepath.Dir(cfg.Logging.ErrorLog),
                                "php-error.log",
                        )
                }

                if err := phpManager.Start(
                        cfg.PHP.CGIPath,
                        cfg.PHP.ListenAddress,
                        logPath,
                ); err != nil {
                        e.lastError = fmt.Sprintf("PHP startup failed: %v", err)
                        return e.statusLocked()
                }
        }

        address := net.JoinHostPort(
                cfg.Server.Address,
                fmt.Sprint(cfg.Server.Port),
        )

        listener, err := net.Listen("tcp", address)
        if err != nil {
                if phpManager != nil {
                        _ = phpManager.Stop()
                }

                e.lastError = fmt.Sprintf("Cannot listen on %s: %v", address, err)
                return e.statusLocked()
        }

        e.config = cfg
        e.php = phpManager

        server := &http.Server{
                Handler:           newEngineHandler(cfg, phpManager),
                ReadHeaderTimeout: engineReadHeaderTimeout(cfg),
        }

        e.server = server
        e.listener = listener
        e.running = true
        e.startedAt = time.Now()
        e.lastError = ""

        go func() {
                serveErr := server.Serve(listener)

                e.mu.Lock()

                if e.server == server {
                        e.running = false
                        e.server = nil
                        e.listener = nil

                        php := e.php
                        e.php = nil

                        if serveErr != nil && serveErr != http.ErrServerClosed {
                                e.lastError = serveErr.Error()
                        }

                        e.mu.Unlock()

                        if serveErr != http.ErrServerClosed && php != nil {
                                _ = php.Stop()
                        }
                        return
                }

                e.mu.Unlock()
        }()

        return e.statusLocked()
}

func (e *EngineService) Stop() EngineStatus {
        e.mu.Lock()

        server := e.server
        php := e.php

        if server == nil {
                e.running = false
                e.php = nil
                status := e.statusLocked()
                e.mu.Unlock()

                if php != nil {
                        if err := php.Stop(); err != nil {
                                status.Error = err.Error()
                        }
                }

                return status
        }

        e.mu.Unlock()

        ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        shutdownErr := server.Shutdown(ctx)
        cancel()

        if shutdownErr != nil {
                _ = server.Close()
        }

        e.mu.Lock()

        if e.server == server {
                e.running = false
                e.server = nil
                e.listener = nil
        }

        if e.php == php {
                e.php = nil
        }

        if shutdownErr != nil {
                e.lastError = fmt.Sprintf("Shutdown failed: %v", shutdownErr)
        } else {
                e.lastError = ""
        }

        status := e.statusLocked()
        e.mu.Unlock()

        if php != nil {
                if err := php.Stop(); err != nil {
                        status.Error = fmt.Sprintf("PHP shutdown failed: %v", err)
                }
        }

        return status
}

func (e *EngineService) Status() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        return e.statusLocked()
}

func (e *EngineService) statusLocked() EngineStatus {
        address := "127.0.0.1"
        port := 8080
        root := ""

        if e.config.Server.Address != "" {
                address = e.config.Server.Address
        }

        if e.config.Server.Port > 0 {
                port = e.config.Server.Port
        }

        if e.config.Web.DocumentRoot != "" {
                root = e.config.Web.DocumentRoot
        }

        var uptime int64
        if e.running && !e.startedAt.IsZero() {
                uptime = int64(time.Since(e.startedAt).Seconds())
        }

        return EngineStatus{
                Running: e.running,
                Address: address,
                Port:    port,
                URL:     fmt.Sprintf("http://%s:%d", address, port),
                Root:    root,
                PID:     os.Getpid(),
                Uptime:  uptime,
                Error:   e.lastError,
        }
}

func newEngineHandler(cfg EngineConfig, php *PHPProcessManager) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                if r.Method != http.MethodGet &&
                        r.Method != http.MethodHead &&
                        r.Method != http.MethodPost {

                        w.Header().Set("Allow", "GET, HEAD, POST")
                        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
                        return
                }

                root, err := filepath.EvalSymlinks(cfg.Web.DocumentRoot)
                if err != nil {
                        http.Error(w, "Web root unavailable", http.StatusInternalServerError)
                        return
                }

                cleanURL := path.Clean("/" + r.URL.Path)
                relativeURL := strings.TrimPrefix(cleanURL, "/")
                candidate := filepath.Join(root, filepath.FromSlash(relativeURL))

                candidate, err = filepath.Abs(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        http.NotFound(w, r)
                        return
                }

                candidate, err = filepath.EvalSymlinks(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        http.NotFound(w, r)
                        return
                }

                info, err := os.Stat(candidate)
                if err != nil {
                        http.NotFound(w, r)
                        return
                }

                if info.IsDir() {
                        if !strings.HasSuffix(r.URL.Path, "/") {
                                http.Redirect(w, r, r.URL.Path+"/", http.StatusPermanentRedirect)
                                return
                        }

                        found := false

                        for _, name := range cfg.Web.DefaultDocuments {
                                if name == "" || filepath.Base(name) != name {
                                        continue
                                }

                                indexPath := filepath.Join(candidate, name)
                                resolvedIndex, resolveErr := filepath.EvalSymlinks(indexPath)

                                if resolveErr != nil || !isInsideRoot(root, resolvedIndex) {
                                        continue
                                }

                                indexInfo, statErr := os.Stat(resolvedIndex)
                                if statErr != nil || indexInfo.IsDir() {
                                        continue
                                }

                                candidate = resolvedIndex
                                info = indexInfo
                                found = true
                                break
                        }

                        if !found {
                                http.Error(w, "Directory listing is disabled", http.StatusForbidden)
                                return
                        }
                }

                if strings.EqualFold(filepath.Ext(candidate), ".php") {
                        if !cfg.PHP.Enabled || php == nil || !php.IsRunning() {
                                http.Error(w, "PHP FastCGI is unavailable", http.StatusServiceUnavailable)
                                return
                        }

                        if err := php.Execute(
                                w,
                                r,
                                candidate,
                                root,
                                "NovaHost Web Engine",
                        ); err != nil {
                                http.Error(
                                        w,
                                        "PHP execution failed: "+err.Error(),
                                        http.StatusBadGateway,
                                )
                        }
                        return
                }

                if r.Method == http.MethodPost {
                        w.Header().Set("Allow", "GET, HEAD")
                        http.Error(w, "Method not allowed for static files", http.StatusMethodNotAllowed)
                        return
                }

                file, err := os.Open(candidate)
                if err != nil {
                        http.NotFound(w, r)
                        return
                }
                defer file.Close()

                if contentType := mime.TypeByExtension(filepath.Ext(candidate)); contentType != "" {
                        w.Header().Set("Content-Type", contentType)
                }

                http.ServeContent(w, r, filepath.Base(candidate), info.ModTime(), file)
        })
}


========== D:\NovaHost\backup\config-manager-20261129-024516\engine.go ==========
package main

import (
        "context"
        "fmt"
        "mime"
        "net"
        "net/http"
        "os"
        "path"
        "path/filepath"
        "strings"
        "sync"
        "time"
)

type EngineStatus struct {
        Running bool   `json:"running"`
        Address string `json:"address"`
        Port    int    `json:"port"`
        URL     string `json:"url"`
        Root    string `json:"root"`
        PID     int    `json:"pid"`
        Uptime  int64  `json:"uptime"`
        Error   string `json:"error"`
}

type EngineService struct {
        mu        sync.Mutex
        server    *http.Server
        listener  net.Listener
        php       *PHPProcessManager
        running   bool
        startedAt time.Time
        lastError string
        config    EngineConfig
}

func (e *EngineService) Start() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        if e.running {
                return e.statusLocked()
        }

        cfg, _, err := loadEngineConfig()
        if err != nil {
                e.lastError = err.Error()
                return e.statusLocked()
        }

        var phpManager *PHPProcessManager

        if cfg.PHP.Enabled {
                host, _, splitErr := net.SplitHostPort(cfg.PHP.ListenAddress)
                if splitErr != nil {
                        e.lastError = fmt.Sprintf("Invalid PHP FastCGI address: %v", splitErr)
                        return e.statusLocked()
                }

                ip := net.ParseIP(host)
                if ip == nil || !ip.IsLoopback() {
                        e.lastError = "PHP FastCGI must listen on a loopback IP address"
                        return e.statusLocked()
                }

                phpManager = &PHPProcessManager{}

                logPath := ""
                if cfg.Logging.ErrorLog != "" {
                        logPath = filepath.Join(
                                filepath.Dir(cfg.Logging.ErrorLog),
                                "php-error.log",
                        )
                }

                if err := phpManager.Start(
                        cfg.PHP.CGIPath,
                        cfg.PHP.ListenAddress,
                        logPath,
                ); err != nil {
                        e.lastError = fmt.Sprintf("PHP startup failed: %v", err)
                        return e.statusLocked()
                }
        }

        address := net.JoinHostPort(
                cfg.Server.Address,
                fmt.Sprint(cfg.Server.Port),
        )

        listener, err := net.Listen("tcp", address)
        if err != nil {
                if phpManager != nil {
                        _ = phpManager.Stop()
                }

                e.lastError = fmt.Sprintf("Cannot listen on %s: %v", address, err)
                return e.statusLocked()
        }

        e.config = cfg
        e.php = phpManager

        server := &http.Server{
                Handler:           newEngineHandler(cfg, phpManager),
                ReadHeaderTimeout: engineReadHeaderTimeout(cfg),
        }

        e.server = server
        e.listener = listener
        e.running = true
        e.startedAt = time.Now()
        e.lastError = ""

        go func() {
                serveErr := server.Serve(listener)

                e.mu.Lock()

                if e.server == server {
                        e.running = false
                        e.server = nil
                        e.listener = nil

                        php := e.php
                        e.php = nil

                        if serveErr != nil && serveErr != http.ErrServerClosed {
                                e.lastError = serveErr.Error()
                        }

                        e.mu.Unlock()

                        if serveErr != http.ErrServerClosed && php != nil {
                                _ = php.Stop()
                        }
                        return
                }

                e.mu.Unlock()
        }()

        return e.statusLocked()
}

func (e *EngineService) Stop() EngineStatus {
        e.mu.Lock()

        server := e.server
        php := e.php

        if server == nil {
                e.running = false
                e.php = nil
                status := e.statusLocked()
                e.mu.Unlock()

                if php != nil {
                        if err := php.Stop(); err != nil {
                                status.Error = err.Error()
                        }
                }

                return status
        }

        e.mu.Unlock()

        ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        shutdownErr := server.Shutdown(ctx)
        cancel()

        if shutdownErr != nil {
                _ = server.Close()
        }

        e.mu.Lock()

        if e.server == server {
                e.running = false
                e.server = nil
                e.listener = nil
        }

        if e.php == php {
                e.php = nil
        }

        if shutdownErr != nil {
                e.lastError = fmt.Sprintf("Shutdown failed: %v", shutdownErr)
        } else {
                e.lastError = ""
        }

        status := e.statusLocked()
        e.mu.Unlock()

        if php != nil {
                if err := php.Stop(); err != nil {
                        status.Error = fmt.Sprintf("PHP shutdown failed: %v", err)
                }
        }

        return status
}

func (e *EngineService) Status() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        return e.statusLocked()
}

func (e *EngineService) statusLocked() EngineStatus {
        address := "127.0.0.1"
        port := 8080
        root := ""

        if e.config.Server.Address != "" {
                address = e.config.Server.Address
        }

        if e.config.Server.Port > 0 {
                port = e.config.Server.Port
        }

        if e.config.Web.DocumentRoot != "" {
                root = e.config.Web.DocumentRoot
        }

        var uptime int64
        if e.running && !e.startedAt.IsZero() {
                uptime = int64(time.Since(e.startedAt).Seconds())
        }

        return EngineStatus{
                Running: e.running,
                Address: address,
                Port:    port,
                URL:     fmt.Sprintf("http://%s:%d", address, port),
                Root:    root,
                PID:     os.Getpid(),
                Uptime:  uptime,
                Error:   e.lastError,
        }
}

func newEngineHandler(cfg EngineConfig, php *PHPProcessManager) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                if r.Method != http.MethodGet &&
                        r.Method != http.MethodHead &&
                        r.Method != http.MethodPost {

                        w.Header().Set("Allow", "GET, HEAD, POST")
                        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
                        return
                }

                root, err := filepath.EvalSymlinks(cfg.Web.DocumentRoot)
                if err != nil {
                        http.Error(w, "Web root unavailable", http.StatusInternalServerError)
                        return
                }

                cleanURL := path.Clean("/" + r.URL.Path)
                relativeURL := strings.TrimPrefix(cleanURL, "/")
                candidate := filepath.Join(root, filepath.FromSlash(relativeURL))

                candidate, err = filepath.Abs(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        http.NotFound(w, r)
                        return
                }

                candidate, err = filepath.EvalSymlinks(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        http.NotFound(w, r)
                        return
                }

                info, err := os.Stat(candidate)
                if err != nil {
                        http.NotFound(w, r)
                        return
                }

                if info.IsDir() {
                        if !strings.HasSuffix(r.URL.Path, "/") {
                                http.Redirect(w, r, r.URL.Path+"/", http.StatusPermanentRedirect)
                                return
                        }

                        found := false

                        for _, name := range cfg.Web.DefaultDocuments {
                                if name == "" || filepath.Base(name) != name {
                                        continue
                                }

                                indexPath := filepath.Join(candidate, name)
                                resolvedIndex, resolveErr := filepath.EvalSymlinks(indexPath)

                                if resolveErr != nil || !isInsideRoot(root, resolvedIndex) {
                                        continue
                                }

                                indexInfo, statErr := os.Stat(resolvedIndex)
                                if statErr != nil || indexInfo.IsDir() {
                                        continue
                                }

                                candidate = resolvedIndex
                                info = indexInfo
                                found = true
                                break
                        }

                        if !found {
                                http.Error(w, "Directory listing is disabled", http.StatusForbidden)
                                return
                        }
                }

                if strings.EqualFold(filepath.Ext(candidate), ".php") {
                        if !cfg.PHP.Enabled || php == nil || !php.IsRunning() {
                                http.Error(w, "PHP FastCGI is unavailable", http.StatusServiceUnavailable)
                                return
                        }

                        if err := php.Execute(
                                w,
                                r,
                                candidate,
                                root,
                                "NovaHost Web Engine",
                        ); err != nil {
                                http.Error(
                                        w,
                                        "PHP execution failed: "+err.Error(),
                                        http.StatusBadGateway,
                                )
                        }
                        return
                }

                if r.Method == http.MethodPost {
                        w.Header().Set("Allow", "GET, HEAD")
                        http.Error(w, "Method not allowed for static files", http.StatusMethodNotAllowed)
                        return
                }

                file, err := os.Open(candidate)
                if err != nil {
                        http.NotFound(w, r)
                        return
                }
                defer file.Close()

                if contentType := mime.TypeByExtension(filepath.Ext(candidate)); contentType != "" {
                        w.Header().Set("Content-Type", contentType)
                }

                http.ServeContent(w, r, filepath.Base(candidate), info.ModTime(), file)
        })
}


========== D:\NovaHost\backup\Engine_Config_20261126_225801\engine.go ==========
package main

import (
        "context"
        "fmt"
        "net"
        "net/http"
        "os"
        "sync"
        "time"
)

type EngineStatus struct {
        Running bool   `json:"running"`
        Address string `json:"address"`
        Port    int    `json:"port"`
        URL     string `json:"url"`
        Root    string `json:"root"`
        PID     int    `json:"pid"`
        Uptime  int64  `json:"uptime"`
        Error   string `json:"error"`
}

type EngineService struct {
        mu        sync.Mutex
        server    *http.Server
        listener  net.Listener
        running   bool
        startedAt time.Time
        lastError string
}

const (
        engineAddress = "127.0.0.1"
        enginePort    = 8080
        engineRoot    = `D:\NovaHost\home\public`
)

func (e *EngineService) Start() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        if e.running {
                return e.statusLocked()
        }

        info, err := os.Stat(engineRoot)
        if err != nil {
                e.lastError = fmt.Sprintf("Web root not found: %v", err)
                return e.statusLocked()
        }
        if !info.IsDir() {
                e.lastError = "Web root is not a directory"
                return e.statusLocked()
        }

        address := net.JoinHostPort(engineAddress, fmt.Sprint(enginePort))
        listener, err := net.Listen("tcp", address)
        if err != nil {
                e.lastError = fmt.Sprintf("Cannot listen on %s: %v", address, err)
                return e.statusLocked()
        }

        server := &http.Server{
                Handler:           http.FileServer(http.Dir(engineRoot)),
                ReadHeaderTimeout: 10 * time.Second,
        }

        e.server = server
        e.listener = listener
        e.running = true
        e.startedAt = time.Now()
        e.lastError = ""

        go func() {
                err := server.Serve(listener)

                e.mu.Lock()
                defer e.mu.Unlock()

                if e.server == server {
                        e.running = false
                        e.server = nil
                        e.listener = nil

                        if err != nil && err != http.ErrServerClosed {
                                e.lastError = err.Error()
                        }
                }
        }()

        return e.statusLocked()
}

func (e *EngineService) Stop() EngineStatus {
        e.mu.Lock()
        server := e.server

        if server == nil {
                e.running = false
                status := e.statusLocked()
                e.mu.Unlock()
                return status
        }

        e.mu.Unlock()

        ctx, cancel := contextWithTimeout(5 * time.Second)
        defer cancel()

        err := server.Shutdown(ctx)

        e.mu.Lock()
        defer e.mu.Unlock()

        if e.server == server {
                e.running = false
                e.server = nil
                e.listener = nil
        }

        if err != nil {
                e.lastError = fmt.Sprintf("Shutdown failed: %v", err)
        } else {
                e.lastError = ""
        }

        return e.statusLocked()
}

func (e *EngineService) Status() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        return e.statusLocked()
}

func (e *EngineService) statusLocked() EngineStatus {
        var uptime int64
        if e.running && !e.startedAt.IsZero() {
                uptime = int64(time.Since(e.startedAt).Seconds())
        }

        return EngineStatus{
                Running: e.running,
                Address: engineAddress,
                Port:    enginePort,
                URL:     fmt.Sprintf("http://%s:%d", engineAddress, enginePort),
                Root:    engineRoot,
                PID:     os.Getpid(),
                Uptime:  uptime,
                Error:   e.lastError,
        }
}

func contextWithTimeout(timeout time.Duration) (context.Context, context.CancelFunc) {
        return context.WithTimeout(context.Background(), timeout)
}


========== D:\NovaHost\backup\Engine_FastCGI_20261126_231203\engine.go ==========
package main

import (
    "context"
    "fmt"
    "mime"
    "net"
    "net/http"
    "os"
    "path"
    "path/filepath"
    "strings"
    "sync"
    "time"
)

type EngineStatus struct {
    Running bool   `json:"running"`
    Address string `json:"address"`
    Port    int    `json:"port"`
    URL     string `json:"url"`
    Root    string `json:"root"`
    PID     int    `json:"pid"`
    Uptime  int64  `json:"uptime"`
    Error   string `json:"error"`
}

type EngineService struct {
    mu        sync.Mutex
    server    *http.Server
    listener  net.Listener
    running   bool
    startedAt time.Time
    lastError string
    config    EngineConfig
}

func (e *EngineService) Start() EngineStatus {
    e.mu.Lock()
    defer e.mu.Unlock()

    if e.running {
        return e.statusLocked()
    }

    cfg, _, err := loadEngineConfig()
    if err != nil {
        e.lastError = err.Error()
        return e.statusLocked()
    }

    address := net.JoinHostPort(
        cfg.Server.Address,
        fmt.Sprint(cfg.Server.Port),
    )

    listener, err := net.Listen("tcp", address)
    if err != nil {
        e.lastError = fmt.Sprintf("Cannot listen on %s: %v", address, err)
        return e.statusLocked()
    }

    e.config = cfg

    server := &http.Server{
        Handler:           newEngineHandler(cfg),
        ReadHeaderTimeout: engineReadHeaderTimeout(cfg),
    }

    e.server = server
    e.listener = listener
    e.running = true
    e.startedAt = time.Now()
    e.lastError = ""

    go func() {
        serveErr := server.Serve(listener)

        e.mu.Lock()
        defer e.mu.Unlock()

        if e.server == server {
            e.running = false
            e.server = nil
            e.listener = nil

            if serveErr != nil && serveErr != http.ErrServerClosed {
                e.lastError = serveErr.Error()
            }
        }
    }()

    return e.statusLocked()
}

func (e *EngineService) Stop() EngineStatus {
    e.mu.Lock()
    server := e.server

    if server == nil {
        e.running = false
        status := e.statusLocked()
        e.mu.Unlock()
        return status
    }

    e.mu.Unlock()

    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()

    err := server.Shutdown(ctx)

    e.mu.Lock()
    defer e.mu.Unlock()

    if e.server == server {
        e.running = false
        e.server = nil
        e.listener = nil
    }

    if err != nil {
        e.lastError = fmt.Sprintf("Shutdown failed: %v", err)
    } else {
        e.lastError = ""
    }

    return e.statusLocked()
}

func (e *EngineService) Status() EngineStatus {
    e.mu.Lock()
    defer e.mu.Unlock()

    return e.statusLocked()
}

func (e *EngineService) statusLocked() EngineStatus {
    address := "127.0.0.1"
    port := 8080
    root := ""

    if e.config.Server.Address != "" {
        address = e.config.Server.Address
    }

    if e.config.Server.Port > 0 {
        port = e.config.Server.Port
    }

    if e.config.Web.DocumentRoot != "" {
        root = e.config.Web.DocumentRoot
    }

    var uptime int64
    if e.running && !e.startedAt.IsZero() {
        uptime = int64(time.Since(e.startedAt).Seconds())
    }

    return EngineStatus{
        Running: e.running,
        Address: address,
        Port:    port,
        URL:     fmt.Sprintf("http://%s:%d", address, port),
        Root:    root,
        PID:     os.Getpid(),
        Uptime:  uptime,
        Error:   e.lastError,
    }
}

func newEngineHandler(cfg EngineConfig) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        if r.Method != http.MethodGet && r.Method != http.MethodHead {
            w.Header().Set("Allow", "GET, HEAD")
            http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
            return
        }

        root, err := filepath.EvalSymlinks(cfg.Web.DocumentRoot)
        if err != nil {
            http.Error(w, "Web root unavailable", http.StatusInternalServerError)
            return
        }

        cleanURL := path.Clean("/" + r.URL.Path)
        relativeURL := strings.TrimPrefix(cleanURL, "/")
        candidate := filepath.Join(root, filepath.FromSlash(relativeURL))

        candidate, err = filepath.Abs(candidate)
        if err != nil || !isInsideRoot(root, candidate) {
            http.NotFound(w, r)
            return
        }

        candidate, err = filepath.EvalSymlinks(candidate)
        if err != nil || !isInsideRoot(root, candidate) {
            http.NotFound(w, r)
            return
        }

        info, err := os.Stat(candidate)
        if err != nil {
            http.NotFound(w, r)
            return
        }

        if info.IsDir() {
            if !strings.HasSuffix(r.URL.Path, "/") {
                http.Redirect(w, r, r.URL.Path+"/", http.StatusPermanentRedirect)
                return
            }

            found := false

            for _, name := range cfg.Web.DefaultDocuments {
                if name == "" || filepath.Base(name) != name {
                    continue
                }

                indexPath := filepath.Join(candidate, name)
                resolvedIndex, resolveErr := filepath.EvalSymlinks(indexPath)

                if resolveErr != nil || !isInsideRoot(root, resolvedIndex) {
                    continue
                }

                indexInfo, statErr := os.Stat(resolvedIndex)
                if statErr != nil || indexInfo.IsDir() {
                    continue
                }

                candidate = resolvedIndex
                info = indexInfo
                found = true
                break
            }

            if !found {
                http.Error(w, "Directory listing is disabled", http.StatusForbidden)
                return
            }
        }

        if strings.EqualFold(filepath.Ext(candidate), ".php") {
            http.Error(w, "PHP FastCGI is not connected yet", http.StatusServiceUnavailable)
            return
        }

        file, err := os.Open(candidate)
        if err != nil {
            http.NotFound(w, r)
            return
        }
        defer file.Close()

        if contentType := mime.TypeByExtension(filepath.Ext(candidate)); contentType != "" {
            w.Header().Set("Content-Type", contentType)
        }

        http.ServeContent(w, r, filepath.Base(candidate), info.ModTime(), file)
    })
}

========== D:\NovaHost\backup\VirtualHosts_Before_Routing_20261201_003143\engine.go ==========
package main

import (
        "context"
        "crypto/tls"
        "fmt"
        "mime"
        "net"
        "net/http"
        "os"
        "path"
        "path/filepath"
        "strings"
        "sync"
        "time"
)

type EngineStatus struct {
        Running bool   `json:"running"`
        Address string `json:"address"`
        Port    int    `json:"port"`
        URL     string `json:"url"`
        Root    string `json:"root"`
        PID     int    `json:"pid"`
        Uptime  int64  `json:"uptime"`
        Error   string `json:"error"`
}

type EngineService struct {
        opMu          sync.Mutex
        mu            sync.Mutex
        server        *http.Server
        listener      net.Listener
        httpsServer   *http.Server
        httpsListener net.Listener
        php           *PHPProcessManager
        running       bool
        startedAt     time.Time
        lastError     string
        config        EngineConfig
}

func (e *EngineService) Start() EngineStatus {
        e.opMu.Lock()
        defer e.opMu.Unlock()

        e.mu.Lock()
        defer e.mu.Unlock()

        if e.running {
                return e.statusLocked()
        }

        cfg, root, err := loadEngineConfig()
        if err != nil {
                e.lastError = err.Error()
                return e.statusLocked()
        }

        sslCfg, err := loadSSLConfig(root, cfg.Server.Port)
        if err != nil {
                e.lastError = fmt.Sprintf("SSL configuration failed: %v", err)
                return e.statusLocked()
        }

        address := net.JoinHostPort(
                cfg.Server.Address,
                fmt.Sprint(cfg.Server.Port),
        )

        httpListener, err := net.Listen("tcp", address)
        if err != nil {
                e.lastError = fmt.Sprintf("Cannot listen on %s: %v", address, err)
                return e.statusLocked()
        }

        var httpsListener net.Listener

        if sslCfg.Enabled {
                httpsAddress := net.JoinHostPort(
                        sslCfg.ListenAddress,
                        fmt.Sprint(sslCfg.ListenPort),
                )

                httpsListener, err = net.Listen("tcp", httpsAddress)
                if err != nil {
                        _ = httpListener.Close()
                        e.lastError = fmt.Sprintf("Cannot listen on HTTPS address %s: %v", httpsAddress, err)
                        return e.statusLocked()
                }
        }

        closeListeners := func() {
                _ = httpListener.Close()
                if httpsListener != nil {
                        _ = httpsListener.Close()
                }
        }

        var phpManager *PHPProcessManager

        if cfg.PHP.Enabled {
                host, _, splitErr := net.SplitHostPort(cfg.PHP.ListenAddress)
                if splitErr != nil {
                        closeListeners()
                        e.lastError = fmt.Sprintf("Invalid PHP FastCGI address: %v", splitErr)
                        return e.statusLocked()
                }

                ip := net.ParseIP(host)
                if ip == nil || !ip.IsLoopback() {
                        closeListeners()
                        e.lastError = "PHP FastCGI must listen on a loopback IP address"
                        return e.statusLocked()
                }

                phpManager = &PHPProcessManager{}

                logPath := ""
                if cfg.Logging.ErrorLog != "" {
                        logPath = filepath.Join(
                                filepath.Dir(cfg.Logging.ErrorLog),
                                "php-error.log",
                        )
                }

                if err := phpManager.Start(
                        cfg.PHP.CGIPath,
                        cfg.PHP.ListenAddress,
                        logPath,
                ); err != nil {
                        _ = phpManager.Stop()
                        closeListeners()
                        e.lastError = fmt.Sprintf("PHP startup failed: %v", err)
                        return e.statusLocked()
                }
        }

        handler := newEngineHandler(cfg, phpManager)

        server := &http.Server{
                Handler:           handler,
                ReadHeaderTimeout: engineReadHeaderTimeout(cfg),
        }

        var httpsServer *http.Server

        if sslCfg.Enabled {
                httpsServer = &http.Server{
                        Handler:           handler,
                        ReadHeaderTimeout: engineReadHeaderTimeout(cfg),
                }
        }

        e.config = cfg
        e.php = phpManager
        e.server = server
        e.listener = httpListener
        e.httpsServer = httpsServer
        e.httpsListener = httpsListener
        e.running = true
        e.startedAt = time.Now()
        e.lastError = ""

        go func() {
                serveErr := server.Serve(httpListener)
                if serveErr != nil && serveErr != http.ErrServerClosed {
                        e.handleServeError(server, "HTTP", serveErr)
                }
        }()

        if httpsServer != nil {
                tlsListener := tls.NewListener(httpsListener, sslCfg.tlsConfig())

                go func() {
                        serveErr := httpsServer.Serve(tlsListener)
                        if serveErr != nil && serveErr != http.ErrServerClosed {
                                e.handleServeError(httpsServer, "HTTPS", serveErr)
                        }
                }()
        }

        return e.statusLocked()
}

func (e *EngineService) Stop() EngineStatus {
        e.opMu.Lock()
        defer e.opMu.Unlock()

        return e.stopServers("", nil)
}

func (e *EngineService) handleServeError(
        server *http.Server,
        protocol string,
        serveErr error,
) {
        e.opMu.Lock()
        defer e.opMu.Unlock()

        e.mu.Lock()
        active := e.server == server || e.httpsServer == server
        e.mu.Unlock()

        if !active {
                return
        }

        e.stopServers(protocol, serveErr)
}

func (e *EngineService) stopServers(
        protocol string,
        serveErr error,
) EngineStatus {
        e.mu.Lock()

        httpServer := e.server
        httpsServer := e.httpsServer
        httpListener := e.listener
        httpsListener := e.httpsListener
        php := e.php

        hadRuntime := httpServer != nil ||
                httpsServer != nil ||
                httpListener != nil ||
                httpsListener != nil ||
                php != nil

        e.server = nil
        e.listener = nil
        e.httpsServer = nil
        e.httpsListener = nil
        e.php = nil
        e.running = false

        e.mu.Unlock()

        ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)

        var shutdownErrors []string

        servers := []*http.Server{httpServer, httpsServer}

        for _, server := range servers {
                if server == nil {
                        continue
                }

                if err := server.Shutdown(ctx); err != nil {
                        _ = server.Close()
                        shutdownErrors = append(shutdownErrors, err.Error())
                }
        }

        cancel()

        if httpServer == nil && httpListener != nil {
                _ = httpListener.Close()
        }

        if httpsServer == nil && httpsListener != nil {
                _ = httpsListener.Close()
        }

        var phpErr error
        if php != nil {
                phpErr = php.Stop()
        }

        var messages []string

        if serveErr != nil {
                messages = append(
                        messages,
                        fmt.Sprintf("%s server stopped unexpectedly: %v", protocol, serveErr),
                )
        }

        messages = append(messages, shutdownErrors...)

        if phpErr != nil {
                messages = append(
                        messages,
                        fmt.Sprintf("PHP shutdown failed: %v", phpErr),
                )
        }

        e.mu.Lock()

        if len(messages) > 0 {
                e.lastError = strings.Join(messages, "; ")
        } else if hadRuntime {
                e.lastError = ""
        }

        status := e.statusLocked()

        e.mu.Unlock()

        return status
}
func (e *EngineService) Status() EngineStatus {
        e.mu.Lock()
        defer e.mu.Unlock()

        return e.statusLocked()
}

func (e *EngineService) statusLocked() EngineStatus {
        address := "127.0.0.1"
        port := 8080
        root := ""

        if e.config.Server.Address != "" {
                address = e.config.Server.Address
        }

        if e.config.Server.Port > 0 {
                port = e.config.Server.Port
        }

        if e.config.Web.DocumentRoot != "" {
                root = e.config.Web.DocumentRoot
        }

        var uptime int64
        if e.running && !e.startedAt.IsZero() {
                uptime = int64(time.Since(e.startedAt).Seconds())
        }

        return EngineStatus{
                Running: e.running,
                Address: address,
                Port:    port,
                URL:     fmt.Sprintf("http://%s:%d", address, port),
                Root:    root,
                PID:     os.Getpid(),
                Uptime:  uptime,
                Error:   e.lastError,
        }
}

func newEngineHandler(cfg EngineConfig, php *PHPProcessManager) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                if r.Method != http.MethodGet &&
                        r.Method != http.MethodHead &&
                        r.Method != http.MethodPost {

                        w.Header().Set("Allow", "GET, HEAD, POST")
                        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
                        return
                }

                root, err := filepath.EvalSymlinks(cfg.Web.DocumentRoot)
                if err != nil {
                        http.Error(w, "Web root unavailable", http.StatusInternalServerError)
                        return
                }

                cleanURL := path.Clean("/" + r.URL.Path)
                relativeURL := strings.TrimPrefix(cleanURL, "/")
                candidate := filepath.Join(root, filepath.FromSlash(relativeURL))

                candidate, err = filepath.Abs(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        http.NotFound(w, r)
                        return
                }

                candidate, err = filepath.EvalSymlinks(candidate)
                if err != nil || !isInsideRoot(root, candidate) {
                        http.NotFound(w, r)
                        return
                }

                info, err := os.Stat(candidate)
                if err != nil {
                        http.NotFound(w, r)
                        return
                }

                if info.IsDir() {
                        if !strings.HasSuffix(r.URL.Path, "/") {
                                http.Redirect(w, r, r.URL.Path+"/", http.StatusPermanentRedirect)
                                return
                        }

                        found := false

                        for _, name := range cfg.Web.DefaultDocuments {
                                if name == "" || filepath.Base(name) != name {
                                        continue
                                }

                                indexPath := filepath.Join(candidate, name)
                                resolvedIndex, resolveErr := filepath.EvalSymlinks(indexPath)

                                if resolveErr != nil || !isInsideRoot(root, resolvedIndex) {
                                        continue
                                }

                                indexInfo, statErr := os.Stat(resolvedIndex)
                                if statErr != nil || indexInfo.IsDir() {
                                        continue
                                }

                                candidate = resolvedIndex
                                info = indexInfo
                                found = true
                                break
                        }

                        if !found {
                                http.Error(w, "Directory listing is disabled", http.StatusForbidden)
                                return
                        }
                }

                if strings.EqualFold(filepath.Ext(candidate), ".php") {
                        if !cfg.PHP.Enabled || php == nil || !php.IsRunning() {
                                http.Error(w, "PHP FastCGI is unavailable", http.StatusServiceUnavailable)
                                return
                        }

                        if err := php.Execute(
                                w,
                                r,
                                candidate,
                                root,
                                "NovaHost Web Engine",
                        ); err != nil {
                                http.Error(
                                        w,
                                        "PHP execution failed: "+err.Error(),
                                        http.StatusBadGateway,
                                )
                        }
                        return
                }

                if r.Method == http.MethodPost {
                        w.Header().Set("Allow", "GET, HEAD")
                        http.Error(w, "Method not allowed for static files", http.StatusMethodNotAllowed)
                        return
                }

                file, err := os.Open(candidate)
                if err != nil {
                        http.NotFound(w, r)
                        return
                }
                defer file.Close()

                if contentType := mime.TypeByExtension(filepath.Ext(candidate)); contentType != "" {
                        w.Header().Set("Content-Type", contentType)
                }

                http.ServeContent(w, r, filepath.Base(candidate), info.ModTime(), file)
        })
}
