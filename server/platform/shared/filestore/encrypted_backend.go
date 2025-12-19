// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

package filestore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"time"
)

const fileEncryptionPrefix = "fenc::v1::"

// NewEncryptedFileBackend wraps a FileBackend with transparent AES-GCM
// encryption/decryption when a non-empty key is supplied. If key is empty,
// the backend is returned unchanged.
func NewEncryptedFileBackend(base FileBackend, key string) FileBackend {
	if key == "" {
		return base
	}
	return &encryptedFileBackend{
		base: base,
		key:  deriveFileKey(key),
	}
}

type encryptedFileBackend struct {
	base FileBackend
	key  []byte
}

func deriveFileKey(key string) []byte {
	sum := sha256.Sum256([]byte(key))
	return sum[:]
}

func encryptBytes(key []byte, data []byte) ([]byte, error) {
	if len(data) == 0 || bytes.HasPrefix(data, []byte(fileEncryptionPrefix)) {
		return data, nil
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	sealed := gcm.Seal(nil, nonce, data, nil)
	encoded := base64.StdEncoding.EncodeToString(append(nonce, sealed...)) //nolint:makezero
	return append([]byte(fileEncryptionPrefix), []byte(encoded)...), nil
}

func decryptBytes(key []byte, data []byte) ([]byte, error) {
	if len(data) == 0 || !bytes.HasPrefix(data, []byte(fileEncryptionPrefix)) {
		return data, nil
	}

	encoded := bytes.TrimPrefix(data, []byte(fileEncryptionPrefix))
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Decode(raw, encoded)
	if err != nil {
		return nil, err
	}
	raw = raw[:n]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return nil, io.ErrUnexpectedEOF
	}

	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func (e *encryptedFileBackend) DriverName() string                   { return e.base.DriverName() }
func (e *encryptedFileBackend) TestConnection() error                { return e.base.TestConnection() }
func (e *encryptedFileBackend) FileExists(path string) (bool, error) { return e.base.FileExists(path) }
func (e *encryptedFileBackend) FileSize(path string) (int64, error)  { return e.base.FileSize(path) }
func (e *encryptedFileBackend) CopyFile(oldPath, newPath string) error {
	return e.base.CopyFile(oldPath, newPath)
}
func (e *encryptedFileBackend) MoveFile(oldPath, newPath string) error {
	return e.base.MoveFile(oldPath, newPath)
}
func (e *encryptedFileBackend) RemoveFile(path string) error { return e.base.RemoveFile(path) }
func (e *encryptedFileBackend) FileModTime(path string) (time.Time, error) {
	return e.base.FileModTime(path)
}
func (e *encryptedFileBackend) ListDirectory(path string) ([]string, error) {
	return e.base.ListDirectory(path)
}
func (e *encryptedFileBackend) ListDirectoryRecursively(path string) ([]string, error) {
	return e.base.ListDirectoryRecursively(path)
}
func (e *encryptedFileBackend) RemoveDirectory(path string) error {
	return e.base.RemoveDirectory(path)
}

// Reader returns a decrypted reader by loading the full file into memory.
// This is acceptable for now to avoid changing backend interfaces.
type readCloseSeeker struct {
	*bytes.Reader
}
func (r *readCloseSeeker) Close() error { return nil }

func (e *encryptedFileBackend) Reader(path string) (ReadCloseSeeker, error) {
	data, err := e.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return &readCloseSeeker{bytes.NewReader(data)}, nil
}

func (e *encryptedFileBackend) ReadFile(path string) ([]byte, error) {
	data, err := e.base.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decryptBytes(e.key, data)
}

func (e *encryptedFileBackend) WriteFile(fr io.Reader, path string) (int64, error) {
	data, err := io.ReadAll(fr)
	if err != nil {
		return 0, err
	}
	enc, err := encryptBytes(e.key, data)
	if err != nil {
		return 0, err
	}
	return e.base.WriteFile(bytes.NewReader(enc), path)
}

func (e *encryptedFileBackend) AppendFile(fr io.Reader, path string) (int64, error) {
	// Read existing decrypted data (if any), append new data, re-encrypt.
	var existing []byte
	exists, err := e.FileExists(path)
	if err != nil {
		return 0, err
	}
	if exists {
		existing, err = e.ReadFile(path)
		if err != nil {
			return 0, err
		}
	}
	newData, err := io.ReadAll(fr)
	if err != nil {
		return 0, err
	}
	combined := append(existing, newData...) //nolint:makezero
	return e.WriteFile(bytes.NewReader(combined), path)
}

func (e *encryptedFileBackend) ZipReader(path string, deflate bool) (io.ReadCloser, error) {
	// Ignore deflate flag; return decrypted content.
	data, err := e.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}
