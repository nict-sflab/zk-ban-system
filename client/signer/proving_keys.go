package signer

import (
	"archive/tar"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/snark"
	"github.com/consensys/gnark/backend/groth16"
)

func DownloadProvingKeys(url, keyPath string) error {
	res, err := http.Get(url)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("download proving keys: HTTP %s", res.Status)
	}

	if err := os.MkdirAll(keyPath, 0o755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(keyPath, ".proving-keys-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	archive := tar.NewReader(res.Body)
	for _, name := range core.ProvingKeyFiles {
		header, err := archive.Next()
		if err != nil {
			return fmt.Errorf("read proving key file %s: %w", name, err)
		}
		if header.Name != name || header.Typeflag != tar.TypeReg {
			return fmt.Errorf("unexpected proving key archive entry %q", header.Name)
		}
		file, err := os.OpenFile(filepath.Join(staging, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(file, archive)
		closeErr := file.Close()
		if copyErr != nil {
			return fmt.Errorf("download %s: %w", name, copyErr)
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if _, err := archive.Next(); err != io.EOF {
		return fmt.Errorf("unexpected data after proving keys")
	}
	names := append([]string(nil), core.ProvingKeyFiles[:]...)
	for _, name := range core.ProvingKeyFiles {
		if !strings.HasPrefix(name, dump.EXPORT+"_") {
			continue
		}
		rawName := strings.TrimPrefix(name, dump.EXPORT+"_")
		if err := importProvingKey(filepath.Join(staging, name), filepath.Join(staging, rawName)); err != nil {
			return fmt.Errorf("import %s: %w", name, err)
		}
		names = append(names, rawName)
	}
	for _, name := range names {
		if err := os.Rename(filepath.Join(staging, name), filepath.Join(keyPath, name)); err != nil {
			return fmt.Errorf("install %s: %w", name, err)
		}
	}
	return nil
}

func importProvingKey(exportPath, rawPath string) error {
	input, err := os.Open(exportPath)
	if err != nil {
		return err
	}
	defer input.Close()
	key := groth16.NewProvingKey(snark.EcCurve)
	if _, err := key.ReadFrom(input); err != nil {
		return err
	}
	output, err := os.OpenFile(rawPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	writeErr := key.WriteDump(output)
	closeErr := output.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
