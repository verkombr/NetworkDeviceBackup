// Package cofre cifra as senhas dos equipamentos antes de irem para o banco.
package cofre

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Cofre struct{ aead cipher.AEAD }

// Abrir lê a chave do arquivo. Se o arquivo não existe e criar é verdadeiro, gera uma chave nova.
func Abrir(caminho string, criar bool) (*Cofre, error) {
	b, err := os.ReadFile(caminho)
	if errors.Is(err, os.ErrNotExist) && criar {
		k := make([]byte, 32)
		rand.Read(k)
		b = []byte(base64.StdEncoding.EncodeToString(k) + "\n")
		if err := os.MkdirAll(filepath.Dir(caminho), 0o750); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(caminho, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err = f.Write(b); err == nil {
			err = f.Sync()
		}
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("chave das senhas (%s): %w", caminho, err)
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("chave das senhas inválida em %s", caminho)
	}
	bl, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(bl)
	if err != nil {
		return nil, err
	}
	return &Cofre{a}, nil
}

func (c *Cofre) Cifrar(s string) string {
	if s == "" {
		return ""
	}
	n := make([]byte, c.aead.NonceSize())
	rand.Read(n)
	return base64.StdEncoding.EncodeToString(c.aead.Seal(n, n, []byte(s), nil))
}

func (c *Cofre) Decifrar(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) < c.aead.NonceSize() {
		return "", errors.New("senha gravada está corrompida")
	}
	p, err := c.aead.Open(nil, b[:c.aead.NonceSize()], b[c.aead.NonceSize():], nil)
	if err != nil {
		return "", errors.New("a chave atual não abre a senha gravada")
	}
	return string(p), nil
}
