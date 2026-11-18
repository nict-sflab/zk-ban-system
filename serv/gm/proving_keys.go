package gm

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban/dump"
	"github.com/labstack/echo/v4"
)

func (serv *GMServer[T]) ProvingKeysEndpoint() func(c echo.Context) error {
	return func(c echo.Context) error {
		files := make([]*os.File, len(core.ProvingKeyFiles))
		headers := make([]*tar.Header, len(core.ProvingKeyFiles))
		for i, name := range core.ProvingKeyFiles {
			file, err := os.Open(filepath.Join(dump.KeyPath, name))
			if err != nil {
				return fmt.Errorf("open proving key file %s: %w", name, err)
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("proving key file %s is not a regular file", name)
			}
			files[i] = file
			headers[i] = &tar.Header{Name: name, Mode: 0o644, Size: info.Size()}
		}

		c.Response().Header().Set(echo.HeaderContentType, "application/x-tar")
		c.Response().Header().Set(echo.HeaderContentDisposition, `attachment; filename="proving-keys.tar"`)
		archive := tar.NewWriter(c.Response())
		for i, file := range files {
			if err := archive.WriteHeader(headers[i]); err != nil {
				return err
			}
			if _, err := io.Copy(archive, file); err != nil {
				return err
			}
		}
		return archive.Close()
	}
}
