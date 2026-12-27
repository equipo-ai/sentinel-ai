package storage

import (
	"context"
	"encoding/binary"
	"hash/fnv"
	"math"
	"strings"
	"unicode"
)

const DefaultEmbeddingDim = 256

type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
}

// LocalHashEmbedder produces deterministic, L2-normalized feature-hashing embeddings
// from normalized tokens and character trigrams. Zero network or model dependencies.
type LocalHashEmbedder struct {
	Dim int
}

func NewLocalHashEmbedder(dim int) *LocalHashEmbedder {
	if dim <= 0 {
		dim = DefaultEmbeddingDim
	}
	return &LocalHashEmbedder{Dim: dim}
}

func (e *LocalHashEmbedder) Embed(_ context.Context, text string) ([]float32, error) {
	dim := e.Dim
	if dim <= 0 {
		dim = DefaultEmbeddingDim
	}
	vec := make([]float32, dim)
	tokens := tokenize(text)
	for _, tok := range tokens {
		addFeature(vec, "tok:"+tok, 2.0)
		runes := []rune(tok)
		if len(runes) >= 3 {
			for i := 0; i <= len(runes)-3; i++ {
				addFeature(vec, "tri:"+string(runes[i:i+3]), 0.6)
			}
		}
	}
	normalizeL2(vec)
	return vec, nil
}

func tokenize(text string) []string {
	var b strings.Builder
	for _, r := range strings.ToLower(text) {
		r = foldAccent(r)
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-' || r == ':' || r == '/' {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	raw := strings.Fields(b.String())
	out := make([]string, 0, len(raw)*2)
	for _, tok := range raw {
		tok = strings.Trim(tok, ".-_:/")
		if tok == "" {
			continue
		}
		out = append(out, tok)
		// Also emit alphanumeric sub-parts so IPs/paths/ports match individual pieces
		if strings.ContainsAny(tok, ".-_:/") {
			for _, sub := range strings.FieldsFunc(tok, func(r rune) bool {
				return r == '.' || r == '-' || r == '_' || r == ':' || r == '/'
			}) {
				if len(sub) >= 2 {
					out = append(out, sub)
				}
			}
		}
	}
	return out
}

func foldAccent(r rune) rune {
	switch r {
	case 'á', 'à', 'ä', 'â', 'ã':
		return 'a'
	case 'é', 'è', 'ë', 'ê':
		return 'e'
	case 'í', 'ì', 'ï', 'î':
		return 'i'
	case 'ó', 'ò', 'ö', 'ô', 'õ':
		return 'o'
	case 'ú', 'ù', 'ü', 'û':
		return 'u'
	case 'ñ':
		return 'n'
	default:
		return r
	}
}

func addFeature(vec []float32, feat string, weight float64) {
	h := fnv.New64a()
	_, _ = h.Write([]byte(feat))
	sum := h.Sum64()
	idx := int(sum % uint64(len(vec)))
	sign := 1.0
	if (sum>>63)&1 == 1 {
		sign = -1.0
	}
	vec[idx] += float32(sign * weight)
}

func normalizeL2(vec []float32) {
	var sum float64
	for _, v := range vec {
		sum += float64(v) * float64(v)
	}
	norm := math.Sqrt(sum)
	if norm == 0 {
		return
	}
	inv := float32(1.0 / norm)
	for i := range vec {
		vec[i] *= inv
	}
}

func CosineSimilarity(a, b []float32) float64 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	if n == 0 {
		return 0
	}
	var dot, normA, normB float64
	for i := 0; i < n; i++ {
		av := float64(a[i])
		bv := float64(b[i])
		dot += av * bv
		normA += av * av
		normB += bv * bv
	}
	if normA == 0 || normB == 0 {
		return 0
	}
	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}

func EncodeFloat32s(vec []float32) []byte {
	buf := make([]byte, len(vec)*4)
	for i, v := range vec {
		binary.LittleEndian.PutUint32(buf[i*4:], math.Float32bits(v))
	}
	return buf
}

func DecodeFloat32s(buf []byte) []float32 {
	n := len(buf) / 4
	vec := make([]float32, n)
	for i := 0; i < n; i++ {
		vec[i] = math.Float32frombits(binary.LittleEndian.Uint32(buf[i*4:]))
	}
	return vec
}
