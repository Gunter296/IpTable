package server

import (
	"context"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/web/audit"
)

// Config là cấu hình tiến trình web (env ITABLE_WEB_*).
type Config struct {
	ListenAddr     string
	DSN            string
	StaticFS       fs.FS
	LockThreshold  int
	LockMinutes    int
	SessionHours   int
	TempPwHours    int
	BasePath       string // đường dẫn gốc khi chạy sau reverse proxy (vd "/itable"); rỗng = phục vụ ở "/"
	TLS            bool
	TrustProxy     bool
	MaxUploadFiles int
	MaxUploadBytes int64
	UploadDir      string // thư mục tạm cho upload Web (mỗi lần tải một thư mục con riêng)
	InboxDir       string // thư mục nhận (chỉ đọc dung lượng đĩa)
	MaintDailyAt   string // giờ chạy dọn dẹp hằng ngày HH:MM (hiển thị next_run)
	SchemasDir     string // thư mục schemas (kiểm tra cấu hình rủi ro)
	PolicyYAML     string // policy.v1.yaml dùng khởi tạo phiên bản cấu hình đầu tiên
}

// withDefaults điền giá trị mặc định cho trường bằng 0.
func (c Config) withDefaults() Config {
	def := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	c.BasePath, _ = NormalizeBasePath(c.BasePath)
	def(&c.LockThreshold, 10)
	def(&c.LockMinutes, 15)
	def(&c.SessionHours, 8)
	def(&c.TempPwHours, 72)
	def(&c.MaxUploadFiles, 25000)
	if c.MaxUploadBytes == 0 {
		c.MaxUploadBytes = 512 << 20
	}
	return c
}

// ConfigFromEnv đọc cấu hình từ biến môi trường.
func ConfigFromEnv() Config {
	num := func(k string) int {
		n, _ := strconv.Atoi(os.Getenv(k))
		return n
	}
	return Config{
		ListenAddr: envOr("ITABLE_WEB_LISTEN", "127.0.0.1:8080"), DSN: os.Getenv("ITABLE_WEB_DSN"),
		LockThreshold: num("ITABLE_WEB_LOCK_THRESHOLD"), LockMinutes: num("ITABLE_WEB_LOCK_MINUTES"),
		SessionHours: num("ITABLE_WEB_SESSION_HOURS"), TempPwHours: num("ITABLE_WEB_TEMPPW_HOURS"),
		BasePath: os.Getenv("ITABLE_WEB_BASE_PATH"),
		TLS:      os.Getenv("ITABLE_WEB_TLS") == "1", TrustProxy: os.Getenv("ITABLE_WEB_TRUST_PROXY") == "1",
		MaxUploadFiles: num("ITABLE_WEB_MAX_UPLOAD_FILES"),
		MaxUploadBytes: int64(num("ITABLE_WEB_MAX_UPLOAD_MB")) << 20,
		UploadDir:      envOr("ITABLE_WEB_UPLOAD_DIR", "/data/inbox/_upload"),
		InboxDir:       envOr("ITABLE_WEB_INBOX", "/data/inbox"),
		MaintDailyAt:   envOr("ITABLE_WEB_MAINT_DAILY_AT", "03:00"),
		SchemasDir:     envOr("ITABLE_SCHEMAS", "schemas"),
		PolicyYAML:     envOr("ITABLE_POLICY_YAML", "config/policy.v1.yaml"),
	}
}

// envOr trả giá trị biến môi trường hoặc mặc định.
func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// Deps là phụ thuộc của Server.
type Deps struct {
	Pool     *pgxpool.Pool
	Sessions SessionResolver
	Audit    *audit.Writer
	Now      func() time.Time
	ErrorLog func(WebError) // ghi lỗi 500 vào bảng error_log (D-281); nil = chỉ log stderr
}

// Server là http.Handler của itable-web.
type Server struct {
	Cfg  Config
	Deps Deps
	mux  *http.ServeMux
}

// New dựng Server với router rỗng, file tĩnh, /healthz và 404 JSON cho /api/.
func New(cfg Config, deps Deps) *Server {
	cfg = cfg.withDefaults()
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Audit == nil && deps.Pool != nil {
		deps.Audit = &audit.Writer{Pool: deps.Pool}
	}
	s := &Server{Cfg: cfg, Deps: deps, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, http.StatusNotFound, "not_found", "Endpoint không tồn tại: "+r.Method+" "+r.URL.Path)
	})
	s.mux.Handle("/", s.staticHandler())
	return s
}

// healthz trả 200 khi DB trả lời được trong 2 giây.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if s.Deps.Pool == nil || s.Deps.Pool.Ping(ctx) != nil {
		WriteError(w, http.StatusServiceUnavailable, "db_down", "Cơ sở dữ liệu chưa sẵn sàng.")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// blockedStatic là các file mock không bao giờ được phục vụ (D-214, Task 14).
var blockedStatic = map[string]bool{"mock-api.js": true, "mock-data.js": true}

// staticHandler phục vụ StaticFS, chặn file mock và đường dẫn lạ.
func (s *Server) staticHandler() http.Handler {
	if s.Cfg.StaticFS == nil {
		return http.NotFoundHandler()
	}
	files := http.FileServerFS(s.Cfg.StaticFS)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if blockedStatic[p[strings.LastIndex(p, "/")+1:]] || strings.Contains(p, "..") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", staticCacheControl(p))
		files.ServeHTTP(w, r)
	})
}

// ServeHTTP gắn header an toàn rồi chuyển cho mux.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'")
	withGzip(s.withBasePath(s.withVersion(s.withRequestLog(s.mux)))).ServeHTTP(w, r)
}

// staticCacheControl: vendor/ ít đổi nên cache 1 ngày; còn lại phải kiểm lại (ETag/Last-Modified) mỗi lần để không dính bản cũ sau khi deploy.
func staticCacheControl(p string) string {
	if strings.Contains(p, "/vendor/") {
		return "public, max-age=86400"
	}
	return "no-cache"
}
