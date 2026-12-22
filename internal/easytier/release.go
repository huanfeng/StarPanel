package easytier

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Version 是随 StarPanel 验证过的 EasyTier 版本。升级时同时更新下面的 SHA-256（压缩包取自 GitHub Release 的
// digest，core、cli 是包内两个程序各自的哈希）以及 config.go 中的字段名单。
const Version = "2.6.4"

type asset struct{ name, sha256, core, cli string }

var assets = map[string]asset{
	"amd64": {
		name:   "easytier-linux-x86_64-v2.6.4.zip",
		sha256: "61b659eaedba658fa66fe47d17e1426cdd77e5d02fa15fed447bb4357c09dfd6",
		core:   "35b854e0c5853c02733870488c977200f6aa06d09c08d5dc7f9f9e150e7be8d5",
		cli:    "8da66644ec50dcf618fccf76780991f52dfbe2939797abc0efe0ef4d4c4d3383",
	},
	"arm64": {
		name:   "easytier-linux-aarch64-v2.6.4.zip",
		sha256: "f533ec25a7ea714e09f645615012200278058525795cc3bb690ff011aec1a70f",
		core:   "7bd504e87cad52edacb9ea84ece7397d0afb911101de623a3dfc4a4dbd9e6bb6",
		cli:    "11cd0c957e41057a49e2580ce6490d7bef8bde0a04602e5bd80a4b17cb30b984",
	},
}

const (
	releaseURL      = "https://github.com/EasyTier/EasyTier/releases/download/v" + Version + "/"
	maxArchiveBytes = 64 << 20
	maxBinaryBytes  = 64 << 20
	downloadTimeout = 15 * time.Minute
)

func currentAsset() (asset, error) {
	a, ok := assets[runtime.GOARCH]
	if runtime.GOOS != "linux" || !ok {
		return asset{}, fmt.Errorf("暂不支持在 %s/%s 上运行 EasyTier", runtime.GOOS, runtime.GOARCH)
	}
	return a, nil
}

// normalizeMirror 校验下载镜像前缀；完整的 GitHub 地址会拼接在它后面。
func normalizeMirror(value string) (string, error) {
	value = strings.TrimRight(strings.TrimSpace(value), "/")
	if value == "" {
		return "", nil
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("下载镜像须是 https:// 开头的地址前缀")
	}
	return value, nil
}

func downloadURL(mirror string, a asset) string {
	if mirror == "" {
		return releaseURL + a.name
	}
	return mirror + "/" + releaseURL + a.name
}

func download(ctx context.Context, client *http.Client, address string, progress func(done, total int64)) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("下载失败: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("下载失败: 服务器返回 HTTP %d", res.StatusCode)
	}
	return &progressReader{ReadCloser: res.Body, total: res.ContentLength, report: progress}, nil
}

type progressReader struct {
	io.ReadCloser
	done, total int64
	report      func(done, total int64)
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.done += int64(n)
	r.report(r.done, r.total)
	return n, err
}

// install 校验压缩包的 SHA-256 后解压 easytier-core 与 easytier-cli 到 dir。校验不过不会留下任何文件。
func install(dir string, a asset, src io.Reader) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	work, err := os.MkdirTemp(parent, ".install-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	archive, err := os.Create(filepath.Join(work, "archive.zip"))
	if err != nil {
		return err
	}
	defer archive.Close()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(archive, hash), io.LimitReader(src, maxArchiveBytes+1))
	if err != nil {
		return fmt.Errorf("读取安装包失败: %w", err)
	}
	if size > maxArchiveBytes {
		return errors.New("安装包过大")
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != a.sha256 {
		return fmt.Errorf("安装包校验失败：需要官方发布的 %s（SHA-256 %s…），实际为 %s…", a.name, a.sha256[:12], got[:12])
	}
	reader, err := zip.NewReader(archive, size)
	if err != nil {
		return fmt.Errorf("打开安装包失败: %w", err)
	}
	out := filepath.Join(work, "bin")
	if err := os.Mkdir(out, 0o700); err != nil {
		return err
	}
	for _, name := range []string{coreName, cliName} {
		if err := extract(reader, name, filepath.Join(out, name)); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.Rename(out, dir)
}

func extract(reader *zip.Reader, name, target string) error {
	for _, f := range reader.File {
		if path.Base(f.Name) != name || f.FileInfo().IsDir() {
			continue
		}
		if f.UncompressedSize64 > maxBinaryBytes {
			return fmt.Errorf("%s 过大", name)
		}
		in, err := f.Open()
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
		if err != nil {
			return err
		}
		defer out.Close()
		if _, err := io.Copy(out, io.LimitReader(in, maxBinaryBytes)); err != nil {
			return fmt.Errorf("解压 %s 失败: %w", name, err)
		}
		return out.Close()
	}
	return fmt.Errorf("安装包中没有 %s", name)
}
