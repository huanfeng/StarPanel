package proxy

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"sync"
)

const (
	pbkdfIterations = 100000
	pbkdfKeyLen     = 32
	hashScheme      = "pbkdf2-sha256"
	authCacheMax    = 64
)

type parsedHash struct {
	iter int
	salt []byte
	key  []byte
}

// hashPassword 返回 "pbkdf2-sha256$迭代$盐$哈希"（盐与哈希为 base64）。
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdfIterations, pbkdfKeyLen)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return hashScheme + "$" + strconv.Itoa(pbkdfIterations) + "$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(key), nil
}

func parseHash(s string) (parsedHash, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 4 || parts[0] != hashScheme {
		return parsedHash{}, errors.New("unsupported hash")
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 || iter > 10_000_000 {
		return parsedHash{}, errors.New("bad iterations")
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	key, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(key) != pbkdfKeyLen {
		return parsedHash{}, errors.New("bad hash")
	}
	return parsedHash{iter: iter, salt: salt, key: key}, nil
}

// basicChecker 校验 Basic 认证。PBKDF2 单次约数十毫秒，因此缓存最近成功的凭据摘要，
// 避免浏览器每个请求都重复计算。缓存只存 SHA-256 摘要，随配置变更（路由重建）丢弃。
type basicChecker struct {
	username string
	hash     parsedHash

	mu    sync.Mutex
	cache map[[32]byte]struct{}
}

func newBasicChecker(b *BasicAuth) (*basicChecker, error) {
	h, err := parseHash(b.PasswordHash)
	if err != nil {
		return nil, err
	}
	return &basicChecker{username: b.Username, hash: h}, nil
}

type authResult int

const (
	authOK authResult = iota
	authFail
	authBusy // 并发名额已满，未执行校验
)

// deriveKey 可在测试中替换以统计 PBKDF2 执行次数。
var deriveKey = func(pass string, salt []byte, iter int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, pass, salt, iter, pbkdfKeyLen)
}

// cached 报告该凭据是否刚被成功验证过。命中缓存本身就是"凭据有效"的证明，
// 不需要 PBKDF2，也不是猜测。
func (c *basicChecker) cached(user, pass string) bool {
	token := sha256.Sum256([]byte(user + "\x00" + pass))
	c.mu.Lock()
	_, hit := c.cache[token]
	c.mu.Unlock()
	return hit
}

// check 校验凭据。sem 非 nil 时限制 PBKDF2 的全局并发，拿不到名额立即返回 authBusy，不排队。
func (c *basicChecker) check(user, pass string, sem chan struct{}) authResult {
	token := sha256.Sum256([]byte(user + "\x00" + pass))
	c.mu.Lock()
	_, hit := c.cache[token]
	c.mu.Unlock()
	if hit {
		return authOK
	}
	if sem != nil {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			return authBusy
		}
	}
	// 无论用户名是否匹配都计算哈希，避免通过耗时探测用户名。
	key, err := deriveKey(pass, c.hash.salt, c.hash.iter)
	if err != nil {
		return authFail
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(c.username))
	passOK := subtle.ConstantTimeCompare(key, c.hash.key)
	if userOK&passOK != 1 {
		return authFail
	}
	c.mu.Lock()
	if c.cache == nil || len(c.cache) >= authCacheMax {
		c.cache = make(map[[32]byte]struct{})
	}
	c.cache[token] = struct{}{}
	c.mu.Unlock()
	return authOK
}
