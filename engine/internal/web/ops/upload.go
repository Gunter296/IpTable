package ops

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"itablev2/engine/internal/web/server"
)

// Lỗi của bước nhận file.
var (
	errTooManyFiles = errors.New("quá số file cho phép trong một lần tải")
	errNoFiles      = errors.New("không có file .txt hợp lệ")
	errDupName      = errors.New("trùng tên file trong cùng một lần tải")
)

// stagedFile là một file đã ghi vào thư mục tạm.
type stagedFile struct {
	Name, Path, SHA string
	Header          headerInfo
}

// staged là kết quả nhận một request upload.
type staged struct {
	Dir   string
	Files []stagedFile
}

// safeName chuẩn hoá tên file client gửi: bỏ mọi thành phần thư mục (cả '\'), chặn file ẩn/không phải .txt/ký tự điều khiển.
func safeName(raw string) (string, bool) {
	name := path.Base(strings.ReplaceAll(raw, `\`, "/"))
	if name == "." || name == ".." || name == "/" || name == "" || len(name) > 255 || strings.HasPrefix(name, ".") {
		return "", false
	}
	if !strings.HasSuffix(name, ".txt") || name == "READY" {
		return "", false
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return "", false
		}
	}
	return name, true
}

// newStageDir tạo thư mục tạm riêng (0700) dưới UploadDir cho một lần tải.
func (h *Handler) newStageDir() (string, error) {
	if err := os.MkdirAll(h.Cfg.UploadDir, 0o700); err != nil {
		return "", err
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(h.Cfg.UploadDir, hex.EncodeToString(b[:]))
	return dir, os.Mkdir(dir, 0o700)
}

// stage đọc multipart theo luồng, ghi từng file .txt vào thư mục tạm; lỗi → xoá thư mục tạm.
func (h *Handler) stage(mr *multipart.Reader) (*staged, error) {
	dir, err := h.newStageDir()
	if err != nil {
		return nil, err
	}
	st := &staged{Dir: dir}
	seen := map[string]bool{}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err == nil {
			err = h.stagePart(st, part, seen)
		}
		if err != nil {
			_ = os.RemoveAll(dir)
			return nil, err
		}
	}
	if len(st.Files) == 0 {
		_ = os.RemoveAll(dir)
		return nil, errNoFiles
	}
	return st, nil
}

// stagePart xử lý một part: bỏ qua part không phải file hoặc không hợp lệ; ghi file hợp lệ.
func (h *Handler) stagePart(st *staged, part *multipart.Part, seen map[string]bool) error {
	defer part.Close()
	name, ok := safeName(part.FileName())
	if part.FileName() == "" || !ok {
		_, err := io.Copy(io.Discard, part)
		return err
	}
	if seen[name] {
		return errDupName
	}
	if len(st.Files) >= h.Cfg.MaxUploadFiles {
		return errTooManyFiles
	}
	seen[name] = true
	f, err := os.OpenFile(filepath.Join(st.Dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	_, cerr := io.Copy(io.MultiWriter(f, sum), part)
	if err := f.Close(); cerr == nil {
		cerr = err
	}
	if cerr != nil {
		return cerr
	}
	sf := stagedFile{Name: name, Path: f.Name(), SHA: hex.EncodeToString(sum.Sum(nil))}
	sf.Header = readHeader(sf.Path)
	st.Files = append(st.Files, sf)
	return nil
}

// upload xử lý POST /api/uploads (multipart nhiều file, một lần = một đợt, D-216).
func (h *Handler) upload(w http.ResponseWriter, r *http.Request) {
	mr, err := r.MultipartReader()
	if err != nil {
		server.WriteError(w, 400, "validation_error", "Yêu cầu phải là multipart/form-data.")
		return
	}
	st, err := h.stage(mr)
	if h.uploadError(w, err) {
		return
	}
	res, err := h.submit(r.Context(), st)
	if err != nil {
		_ = os.RemoveAll(st.Dir)
		server.InternalError(w, fmt.Errorf("nộp đợt: %w", err))
		return
	}
	server.AuditFrom(r.Context()).Object = fmt.Sprintf("batch:%s (%d files)", res.BatchID, len(st.Files))
	server.WriteJSON(w, 200, map[string]any{"batch_id": res.BatchID, "files": len(st.Files)})
}

// uploadError ghi phản hồi lỗi tương ứng; trả true nếu đã ghi.
func (h *Handler) uploadError(w http.ResponseWriter, err error) bool {
	var mbe *http.MaxBytesError
	switch {
	case err == nil:
		return false
	case errors.As(err, &mbe), errors.Is(err, errTooManyFiles):
		server.WriteError(w, http.StatusRequestEntityTooLarge, "too_large", "Thư mục quá lớn (vượt số file hoặc dung lượng cho phép); hãy chia nhỏ rồi tải lại.")
	case errors.Is(err, errNoFiles), errors.Is(err, errDupName):
		server.WriteError(w, 400, "validation_error", "Không có file .txt hợp lệ hoặc trùng tên file trong thư mục tải lên.")
	default:
		server.Log.Warn("không đọc được upload", "request_id", w.Header().Get(server.RequestIDHeader), "error", err.Error())
		server.WriteError(w, 400, "validation_error", "Không đọc được dữ liệu tải lên; hãy chọn lại thư mục và gửi lại.")
	}
	return true
}
